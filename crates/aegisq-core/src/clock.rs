//! A limit on the time that the analysis of one file takes.
//!
//! Each reader bounds its own work. Reviews found, again and again, a reader
//! that counted its steps and not what a step costs, so that a small crafted
//! file kept a scan busy for minutes. This is the net under those budgets: a
//! scan reads each file under a clock ([`limited`]), the loops of the readers
//! look at it ([`tick`]), and when it has run out the file is given up and
//! counted as not analysed.
//!
//! It is no hard limit. Nothing looks at the clock inside a call into another
//! library, so one long call runs to its end. The syntax analysis of source
//! code has a process and limits of its own.

use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

thread_local! {
    /// When the time of the file that this thread reads is up.
    static END: Cell<Option<Instant>> = const { Cell::new(None) };
    static STEPS: Cell<u32> = const { Cell::new(0) };
}

/// What [`limited`] gives as the error when the time was up.
#[derive(Debug)]
pub struct TimeUp;

/// The result of `f`, or what it panicked with: [`TimeUp`] when a [`tick`]
/// in it found that `limit` had passed. A clock that runs already stands
/// still meanwhile: a file in an archive has time of its own.
pub fn limited<T>(limit: Duration, f: impl FnOnce() -> T) -> std::thread::Result<T> {
    let start = Instant::now();
    let outer = END.replace(start.checked_add(limit));
    let result = catch_unwind(AssertUnwindSafe(f));
    END.set(outer.and_then(|end| end.checked_add(start.elapsed())));
    result
}

/// Run `f`, whose work is that of many files, without a clock.
pub fn unlimited<T>(f: impl FnOnce() -> T) -> T {
    // A panic leaves no clock behind, and `limited` sets its own again.
    let outer = END.take();
    let result = f();
    END.set(outer);
    result
}

/// Give the file that is read `time` more: what it holds is larger than most.
pub fn extend(time: Duration) {
    END.set(END.get().and_then(|end| end.checked_add(time)));
}

/// How much time the file that is read has left. `None`: no clock runs.
pub fn left() -> Option<Duration> {
    END.get().map(|end| end.saturating_duration_since(Instant::now()))
}

/// A step in the reading of a file. Unwinds to [`limited`] when the time is
/// up, without a panic message; does nothing where no clock runs. Cheap enough
/// for each line, name or entry; not for each byte.
pub fn tick() {
    let steps = STEPS.get().wrapping_add(1);
    STEPS.set(steps);
    // The clock is read rarely: a step takes about a millisecond at most.
    if steps.is_multiple_of(16) && END.get().is_some_and(|end| Instant::now() >= end) {
        resume_unwind(Box::new(TimeUp));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(600);

    fn forever() {
        loop {
            tick();
        }
    }

    #[test]
    fn a_loop_ends_when_its_time_is_up_and_the_next_file_has_its_own() {
        assert!(limited(Duration::from_millis(20), forever).unwrap_err().is::<TimeUp>());
        assert!(END.get().is_none());
        assert_eq!(limited(LONG, || (0..1000).map(|_| tick()).count()).unwrap(), 1000);
        // Without a clock nothing happens.
        (0..1000).for_each(|_| tick());
    }

    #[test]
    fn the_time_of_a_file_inside_does_not_count_for_the_one_around_it() {
        let outer = limited(Duration::from_millis(400), || {
            for _ in 0..3 {
                assert!(limited(Duration::from_millis(200), forever).unwrap_err().is::<TimeUp>());
            }
            (0..64).for_each(|_| tick());
            "done"
        });
        assert_eq!(outer.unwrap(), "done");
        // An outer clock still ends what follows.
        let outer = limited(Duration::from_millis(20), || {
            limited(LONG, tick).unwrap();
            forever();
        });
        assert!(outer.unwrap_err().is::<TimeUp>());
    }

    #[test]
    fn work_for_many_files_has_no_clock_and_a_large_file_gets_more_time() {
        let done = limited(Duration::from_millis(20), || {
            unlimited(|| {
                std::thread::sleep(Duration::from_millis(40));
                (0..64).for_each(|_| tick());
            });
            assert!(END.get().is_some());
            extend(LONG);
            (0..64).for_each(|_| tick());
        });
        assert!(done.is_ok());
        extend(LONG);
        assert!(END.get().is_none());
    }

    #[test]
    fn what_is_left_is_known_while_a_clock_runs() {
        assert_eq!(left(), None);
        let (start, end) = limited(LONG, || (left().unwrap(), limited(Duration::ZERO, || left().unwrap()).unwrap())).unwrap();
        assert!(start <= LONG && start > LONG / 2 && end.is_zero());
    }

    #[test]
    fn a_panic_is_not_taken_for_the_clock() {
        assert!(!limited::<()>(LONG, || resume_unwind(Box::new("on purpose"))).unwrap_err().is::<TimeUp>());
        assert!(END.get().is_none());
    }
}
