//! Zero-dependency `Send` boxed future alias and pure-`std` combinators.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Heap-allocated, pinned, `Send` future returned by async port traits.
///
/// Keeps `ot-mcp-gate-core` free of `async-trait` while guaranteeing object safety
/// for `Arc<dyn Port>` dispatch and `Send` across async worker tasks.
///
/// # Examples
///
/// A `Send` future compiles cleanly against `BoxFuture`:
///
/// ```
/// use ot_mcp_gate_core::domain::error::GateError;
/// use ot_mcp_gate_core::ports::future::BoxFuture;
///
/// fn ok_future() -> BoxFuture<'static, Result<u32, GateError>> {
///     Box::pin(async { Ok(42) })
/// }
///
/// fn assert_send<T: Send>(_: &T) {}
/// let fut = ok_future();
/// assert_send(&fut);
/// ```
///
/// A non-`Send` future holding `std::rc::Rc` across an await point is
/// rejected at compile time:
///
/// ```compile_fail
/// use std::rc::Rc;
/// use ot_mcp_gate_core::domain::error::GateError;
/// use ot_mcp_gate_core::ports::future::BoxFuture;
///
/// fn bad_future() -> BoxFuture<'static, Result<(), GateError>> {
///     Box::pin(async {
///         let rc = Rc::new(());
///         std::future::ready(()).await;
///         drop(rc);
///         Ok(())
///     })
/// }
/// ```
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result of racing two futures with [`Select2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Either<A, B> {
    /// The first future completed before the second.
    Left(A),
    /// The second future completed before the first.
    Right(B),
}

/// Pure-`std` future racing two `Unpin` futures to completion.
#[derive(Debug)]
pub struct Select2<A, B> {
    left: A,
    right: B,
}

impl<A, B> Select2<A, B> {
    /// Creates a new [`Select2`] racing `left` against `right`.
    #[must_use]
    pub const fn new(left: A, right: B) -> Self {
        Self { left, right }
    }
}

impl<A, B> Future for Select2<A, B>
where
    A: Future + Unpin,
    B: Future + Unpin,
{
    type Output = Either<A::Output, B::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(val) = Pin::new(&mut self.left).poll(cx) {
            return Poll::Ready(Either::Left(val));
        }
        if let Poll::Ready(val) = Pin::new(&mut self.right).poll(cx) {
            return Poll::Ready(Either::Right(val));
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::task::{Context, Poll, Waker};

    use super::{BoxFuture, Either, Select2};
    use crate::domain::error::GateError;

    fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        std::pin::Pin::new(fut).poll(&mut cx)
    }

    #[test]
    fn box_future_is_send_and_select2_picks_ready_branch() {
        let mut boxed: BoxFuture<'static, Result<u8, GateError>> = Box::pin(ready(Ok(7)));
        assert_eq!(poll_once(&mut boxed), Poll::Ready(Ok(7)));

        let mut left = Select2::new(ready(1_u8), pending::<u8>());
        assert_eq!(poll_once(&mut left), Poll::Ready(Either::Left(1)));

        let mut right = Select2::new(pending::<u8>(), ready(2_u8));
        assert_eq!(poll_once(&mut right), Poll::Ready(Either::Right(2)));

        let mut neither = Select2::new(pending::<u8>(), pending::<u8>());
        assert_eq!(poll_once(&mut neither), Poll::Pending);
    }
}
