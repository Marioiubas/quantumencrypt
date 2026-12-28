//! A test that time grows with the size of the input and not with its square.
//!
//! A fixed time limit cannot show this: a generous one passes quadratic code,
//! a tight one fails on a busy machine. This compares two sizes of one input
//! instead. Four times the size takes about four times as long when the work is
//! linear and sixteen times as long when it is quadratic; the line is at eight.
//!
//! It is included with `#[path]` by the crates that use it and is part of no
//! product. Mix the pieces of an input: a run of one repeated piece misses
//! work that only a pair of shapes causes, such as long white space before many
//! comment marks.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Below this the clock and the scheduler decide, not the code.
const TOO_SHORT_TO_TELL: Duration = Duration::from_millis(40);

/// Lets other work on the machine end. It is not part of a measurement.
const PAUSE: Duration = Duration::from_millis(500);

/// One measurement of a test program at a time. Two that run beside each other
/// take the memory bus from the larger input more than from the smaller one, and
/// linear code then looks as if it were not. What other tests do is not held back.
static TURN: Mutex<()> = Mutex::new(());

/// Asserts that `run` takes linear time on `make(size)`, measured at `size` and
/// at four times `size`.
///
/// Choose `size` so that a quadratic run at four times the size takes a second
/// or more: a run that ends within 40 ms passes without a comparison. The best of
/// up to sixteen attempts counts, because other work on the machine only adds
/// time. That can last longer than all attempts together, so from the fifth one on
/// there is a pause before each. Quadratic code fails all of them.
#[allow(dead_code)] // Not every crate that includes this file has such a test yet.
pub fn assert_linear<I>(what: &str, size: usize, make: impl Fn(usize) -> I, run: impl Fn(&I)) {
    // A test that failed leaves nothing behind that the next one could trip over.
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let (small, large) = (make(size), make(4 * size));
    let time = |input: &I| {
        let start = Instant::now();
        run(input);
        start.elapsed()
    };
    let (mut short, mut long) = (Duration::MAX, Duration::MAX);
    for attempt in 0..16 {
        if attempt >= 4 {
            std::thread::sleep(PAUSE);
        }
        // One slow run of the small input would let quadratic code pass.
        short = (0..3).fold(short, |best, _| best.min(time(&small)));
        long = long.min(time(&large));
        if long <= TOO_SHORT_TO_TELL || long <= short * 8 {
            return;
        }
    }
    panic!("{what}: size {size} takes {short:?}, four times the size {long:?}");
}
