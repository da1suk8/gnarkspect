#!/usr/bin/env perl
#
# Runs a check when the other checks running on this machine leave room for
# it.
#
#   scripts/in-turn.pl go test ./...
#   scripts/in-turn.pl scripts/test-gnark-versions.sh v0.16.0
#   scripts/in-turn.pl -heavy scripts/compare-with-release.sh
#
# Sessions that work on the same machine, each in its own checkout, run the
# same checks. Several `go test ./...` side by side do not slow each other
# down: most of a run is the tests of cmd/gnarkspect, which start the go
# command on one throwaway module after another. Next to a command that
# starts dozens of those at once, as the comparison with the last release
# does, they hardly move, and when such commands keep coming they reach the
# ten minutes the go command gives a package, which fails a run that has
# nothing wrong with it. Two such commands at once each take a quarter
# longer than one.
#
# So there are two kinds of run, and the two never run next to each other.
# Without -heavy, a command runs next to any number of others started
# without it. With -heavy, a command runs next to at most one other started
# with it. They are served in the order they asked: a command does not start
# while one of the other kind that asked before it is still waiting, and a
# heavy one not while any heavy one that asked before it is.
#
# The command is not changed. Once it may run, this program becomes the
# command (exec): same arguments, same environment but for the one variable
# below, same standard input, output and error, and the exit status is the
# command's own. Nothing is printed when there is nothing to wait for. While
# it waits, it says so on standard error, with the commands it waits for,
# and again every minute; every line of its own starts with "in-turn:".
#
# Every run has a file of its own, with one line about it, in a directory
# that every checkout of this user shares: $GNARKSPECT_TURN_DIR, or
# gnarkspect-turns under $XDG_CACHE_HOME when that is an absolute path, or
# under ~/.cache; a relative $GNARKSPECT_TURN_DIR is taken from the
# directory the run is started in. The run holds a lock (flock) on its file
# from when it asks until it has ended. The command and what it starts
# inherit the lock, on a descriptor numbered 197 or more, or the first free
# one from 10 under a limit of open files below 198: shell scripts open files
# of their own on 3 to 9. A command that closes that descriptor gives up its
# turn. The system gives the lock up when the last of them is gone, however
# they ended.
# A run that was killed therefore blocks nobody, waiting or running, and a
# process it left behind still counts as running. A file nobody holds is
# removed by the next run.
#
# A command started inside a run does not wait: the variable GNARKSPECT_TURN
# names the file of the run it is part of, and an in-turn.pl started with
# it, while that file is held, runs its command at once, with -heavy or
# without.
#
# This never keeps a check from running. If the directory cannot be made or
# written to, the command runs at once, and so it does after 30 minutes of
# waiting, next to whatever is running; both are said on standard error. A
# run that waits because another one was stopped in the moment it read the
# files says that too, and runs after the same time.
# GNARKSPECT_TURN_WAIT=<seconds> sets another time than 30 minutes.
#
# Exit status: the command's. 2 when no command is given or an option is
# not known, 127 when the command is not found, 126 when it cannot be run.

use strict;
use warnings;
use Cwd qw(getcwd);
use Fcntl qw(:flock F_SETFD F_DUPFD);
use POSIX qw(strftime ENOENT);
use Time::HiRes ();

my $me    = 'in-turn';
my $usage = "usage: scripts/in-turn.pl [-heavy] <command> [<argument>...]\n";

my $heavy_at_once = 2;    # heavy commands that may run next to each other
my $heavy         = 0;
while ( @ARGV && $ARGV[0] =~ /^-/ ) {
    my $option = shift @ARGV;
    last if $option eq '--';
    if ( $option eq '-heavy' || $option eq '--heavy' ) {
        $heavy = 1;
        next;
    }
    print STDERR "$me: unknown option $option\n$usage";
    exit 2;
}
if ( !@ARGV ) {
    print STDERR $usage;
    exit 2;
}

sub say_err { print STDERR "$me: $_[0]\n"; }

# One line of text, whatever the arguments hold.
sub flat {
    my ($s) = @_;
    $s =~ s/[^\x20-\x7e]/?/g;
    return length($s) > 160 ? substr( $s, 0, 160 ) . '...' : $s;
}

sub run {
    no warnings 'exec';
    exec { $ARGV[0] } @ARGV;
    my ( $errno, $why ) = ( $! + 0, "$!" );
    say_err( 'cannot run ' . flat( $ARGV[0] ) . ": $why" );
    exit( $errno == ENOENT ? 127 : 126 );
}

# Set once this run has a file. A run that goes on without a turn takes its
# file away first: it must not stay behind as a run that waits.
my ( $mine, $mine_fh );

sub without_turn {
    say_err("$_[0]; running without waiting");
    if ( defined $mine ) {
        unlink $mine;
        close $mine_fh;
    }
    run();
}

my $limit = 30 * 60;    # seconds to wait before running anyway
if ( defined $ENV{GNARKSPECT_TURN_WAIT} && $ENV{GNARKSPECT_TURN_WAIT} ne '' ) {
    if ( $ENV{GNARKSPECT_TURN_WAIT} =~ /^[0-9]+$/ ) {
        $limit = $ENV{GNARKSPECT_TURN_WAIT};
    }
    else {
        say_err( 'GNARKSPECT_TURN_WAIT is not a number of seconds;'
              . " waiting up to $limit s" );
    }
}

my $dir = $ENV{GNARKSPECT_TURN_DIR};
if ( !defined $dir || $dir eq '' ) {
    my $cache = $ENV{XDG_CACHE_HOME};
    if ( !defined $cache || $cache !~ m{^/} ) {
        my $home = $ENV{HOME};
        $home = ( getpwuid($<) )[7] if !defined $home || $home eq '';
        without_turn('no home directory to keep the turns in')
          if !defined $home || $home eq '';
        $cache = "$home/.cache";
    }
    $dir = "$cache/gnarkspect-turns";
}
my $cwd = getcwd();
$cwd = '?' if !defined $cwd;
$dir = "$cwd/$dir" if $dir !~ m{^/};
if ( !-d $dir ) {
    my $why = '';
    for my $d ( $dir =~ m{^(.+)/[^/]+$} ? ( $1, $dir ) : ($dir) ) {
        next if -d $d;
        mkdir $d or $why = "$d: $!";
    }
    without_turn("cannot make $why") if !-d $dir;
}

# A file is held while some process has it open with its lock. Asking for
# the lock on a handle of our own tells: we get it only when nobody has it.
sub held {
    my ($path) = @_;
    open( my $fh, '<', $path ) or return 0;
    my $got = flock( $fh, LOCK_EX | LOCK_NB );
    close $fh;
    return !$got;
}

# Inside a run that is still there, the command runs at once. The variable
# alone does not say so: a run that is over may have left it behind.
my $inside = $ENV{GNARKSPECT_TURN};
run()
  if defined $inside
  && $inside =~ m{^\Q$dir\E/[^/]+\.running$}
  && held($inside);

# The files are <when it asked>-<pid>.<heavy or light>.<waiting or
# running>. They are read, made, renamed and removed only by a process that
# holds the lock on the file "list", and that for a moment at a time.
my $kind  = $heavy ? 'heavy' : 'light';
my $stamp = sprintf '%015d-%07d', Time::HiRes::time() * 1000, $$;

my $start = time;

# The lock on "list" is asked for again and again and never waited in: a run
# that was stopped while it held it must not stop this one for good, or
# without a word.
sub with_list {
    my ($do) = @_;
    open( my $list, '+>>', "$dir/list" )
      or without_turn("cannot open $dir/list: $!");
    my ( $asked, $told ) = ( time, 0 );
    until ( flock( $list, LOCK_EX | LOCK_NB ) ) {
        my $waited = time - $asked;
        without_turn("$dir/list has been held for $waited s by another run")
          if $waited >= 5 && time - $start >= $limit;
        if ( $waited >= 5 && !$told ) {
            say_err("waiting for $dir/list, which another run holds");
            $told = 1;
        }
        Time::HiRes::sleep(0.05);
    }
    my @result = $do->();
    close $list;
    return @result;
}

with_list(
    sub {
        my $path = "$dir/$stamp.$kind.waiting";
        my $line = sprintf "pid %d, asked at %s, in %s: %s\n", $$,
          strftime( '%H:%M:%S', localtime ), flat($cwd), flat("@ARGV");
        if (   !open( $mine_fh, '+>>', $path )
            || !flock( $mine_fh, LOCK_EX | LOCK_NB )
            || !defined syswrite( $mine_fh, $line ) )
        {
            my $why = "$!";
            unlink $path;
            without_turn("cannot make a file in $dir: $why");
        }
        $mine = $path;
        return;
    }
);

# The runs that are in the way of this one, as texts. With none, or when
# told to start anyway, this run becomes a running one before the list is
# let go of.
sub in_the_way {
    my ($start_anyway) = @_;
    return with_list(
        sub {
            opendir( my $dh, $dir ) or without_turn("cannot read $dir: $!");
            my @names = sort readdir $dh;
            closedir $dh;
            my ( @way, @heavy_running );
            for my $name (@names) {
                next
                  if $name !~ /^(\d+-\d+)\.(heavy|light)\.(waiting|running)$/;
                my ( $asked, $its_kind, $state ) = ( $1, $2, $3 );
                next if $asked eq $stamp;
                my $path = "$dir/$name";
                if ( !held($path) ) {
                    unlink $path;
                    next;
                }
                next if $state eq 'waiting' && $asked gt $stamp;
                next if !$heavy && $its_kind eq 'light';
                my $text = '';
                if ( open( my $fh, '<', $path ) ) {
                    $text = <$fh> // '';
                    close $fh;
                    chomp $text;
                }
                $text =
                    ( $state eq 'waiting' ? 'waiting before this one: ' : '' )
                  . ( $its_kind eq 'heavy' ? 'heavy, ' : '' )
                  . ( $text ne '' ? flat($text) : $name );
                if ( $heavy && $its_kind eq 'heavy' && $state eq 'running' ) {
                    push @heavy_running, $text;
                }
                else {
                    push @way, $text;
                }
            }

            # Heavy ones that run are in the way of a heavy one only when
            # there are as many as may run at once.
            push @way, @heavy_running if @heavy_running >= $heavy_at_once;
            if ( !@way || $start_anyway ) {
                my $running = "$dir/$stamp.$kind.running";
                rename( $mine, $running )
                  or without_turn("cannot rename $mine: $!");
                $mine = $running;
            }
            return @way;
        }
    );
}

sub shown {
    my @way  = @_;
    my $more = @way > 3 ? ' and ' . ( @way - 3 ) . ' more' : '';
    splice @way, 3 if @way > 3;
    return join( '; ', @way ) . $more;
}

my $said = 0;
while ( my @way = in_the_way(0) ) {
    my $waited = time - $start;
    if ( $waited >= $limit ) {
        in_the_way(1);
        say_err( "waited $waited s and runs now, next to: " . shown(@way) );
        $said = 0;
        last;
    }
    if ( !$said ) {
        say_err( 'waiting for: ' . shown(@way) );
        $said = time;
    }
    elsif ( time - $said >= 60 ) {
        say_err( "still waiting after $waited s for: " . shown(@way) );
        $said = time;
    }
    Time::HiRes::sleep(0.5);
}
say_err( 'running after ' . ( time - $start ) . ' s' ) if $said;

# The lock goes on into the command on a descriptor out of the way of the
# low numbers that shell scripts open files on (a command that opens a file
# on the descriptor it is on closes it, and the lock is gone with it): 197 or
# more, or from 10 under a lower limit of open files. F_DUPFD takes the first
# free one from that number and leaves it open across exec; the handle of
# this program is closed by exec. Where not even that can be had, the handle
# itself stays open, and that is said.
if (   !defined fcntl( $mine_fh, F_DUPFD, 197 )
    && !defined fcntl( $mine_fh, F_DUPFD, 10 ) )
{
    fcntl( $mine_fh, F_SETFD, 0 ) or without_turn("cannot keep the lock: $!");
    say_err( 'no descriptor from 10 up is free; the lock stays on '
          . fileno($mine_fh)
          . ', and a command that opens a file on it gives up its turn' );
}
$ENV{GNARKSPECT_TURN} = $mine;
run();
