//! Ordered fan-out: independent jobs produced on worker threads, consumed on
//! the calling thread in job order, with what is staged between the two
//! bounded.
//!
//! This is what decodes and encodes the folders of a non-solid archive in
//! parallel. A job is one folder. Workers claim jobs in index order, never more
//! than `window` ahead of the job the caller is consuming, and each job's
//! output goes through its own queue that holds at most `cap` bytes before the
//! worker filling it waits. So the memory between the workers and the caller
//! is bounded by `window` x `cap` (plus one message per queue, which may be
//! larger than `cap` on its own), whatever the jobs produce, and the caller
//! sees every job's output in job order however the workers finished.
//!
//! A caller may also pace the workers: [`run_paced`] asks it, each time a
//! worker is free to start a job, how many may be in hand at once. That is how
//! a thread ceiling changed while a decode runs reaches the folders still to
//! be started.
//!
//! There are no timeouts anywhere: every wait is on a condition — a message, a
//! closed queue, a free place in the window, cancellation — and every change to
//! one of those conditions wakes the waiters. Who is waiting, and for what, is
//! counted under the lock, so that a change nobody waits for costs no wake-up:
//! a folder of one small file is a handful of messages, and most of them reach
//! a queue the caller is not at yet.

use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
};

/// One job's queue.
struct Slot<M> {
    messages: VecDeque<(M, usize)>,
    /// What `messages` weigh, in the producer's units (bytes).
    weight: usize,
    /// A worker has the job.
    claimed: bool,
    /// The worker is done with the job: its sender is gone, whether the job
    /// finished or the worker unwound.
    closed: bool,
}

impl<M> Default for Slot<M> {
    fn default() -> Self {
        Self {
            messages: VecDeque::new(),
            weight: 0,
            claimed: false,
            closed: false,
        }
    }
}

struct State<M> {
    /// The next job a worker will claim.
    next: usize,
    /// Jobs a worker has claimed and is not yet done with.
    busy: usize,
    /// The job the caller is consuming; `slots[0]` is its queue.
    current: usize,
    slots: VecDeque<Slot<M>>,
    /// The caller has stopped: every worker stops at its next send or claim.
    cancelled: bool,
    /// Workers that have not yet exited, so that a caller waiting on a job no
    /// worker is left to claim is told rather than left waiting.
    live: usize,
    /// Producers sleeping on `changed` because a byte queue is full.
    sending: usize,
    /// The caller is asleep on `ready`, and nothing has woken it yet.
    receiving: bool,
    /// Workers sleeping on `admission` because the window is full.
    windowed: usize,
    /// Workers sleeping on `pace` because as many jobs are in hand as may be.
    pacing: usize,
}

impl<M> State<M> {
    /// Whether the caller has to be woken for a change to `job`'s queue: it
    /// is asleep, and waiting for that job. Whoever is told so wakes it, so
    /// that it is woken once.
    fn wake_caller(&mut self, job: usize) -> bool {
        let wake = self.receiving && job == self.current;
        if wake {
            self.receiving = false;
        }
        wake
    }
}

struct Shared<M> {
    state: Mutex<State<M>>,
    changed: Condvar,
    ready: Condvar,
    admission: Condvar,
    pace: Condvar,
    jobs: usize,
    window: usize,
    cap: usize,
}

impl<M> Shared<M> {
    fn lock(&self) -> MutexGuard<'_, State<M>> {
        // The only caller code that runs under this lock is the pace a
        // worker asks for before it claims a job, with nothing half-changed
        // around it. So a poisoned lock is a panic there or in this module's
        // own bookkeeping, and either leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, guard: MutexGuard<'a, State<M>>) -> MutexGuard<'a, State<M>> {
        self.changed
            .wait(guard)
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn slot_mut(state: &mut State<M>, job: usize) -> Option<&mut Slot<M>> {
        let index = job.checked_sub(state.current)?;
        if state.slots.len() <= index {
            state.slots.resize_with(index + 1, Slot::default);
        }
        state.slots.get_mut(index)
    }
}

/// The caller stopped consuming, or moved past this job: stop producing.
#[derive(Debug)]
pub(crate) struct Cancelled;

/// A worker's end of one job's queue.
pub(crate) struct Sender<'a, M> {
    shared: &'a Shared<M>,
    job: usize,
}

impl<M> Sender<'_, M> {
    /// Queues `message`, which weighs `weight`, waiting while the queue holds
    /// `cap` or more. A message is always accepted into an empty queue, so a
    /// message heavier than `cap` passes rather than waiting for ever.
    pub(crate) fn send(&mut self, message: M, weight: usize) -> Result<(), Cancelled> {
        let mut state = self.shared.lock();
        loop {
            if state.cancelled {
                return Err(Cancelled);
            }
            let cap = self.shared.cap;
            let Some(slot) = Shared::slot_mut(&mut state, self.job) else {
                // The caller has moved past this job without reading it all.
                return Err(Cancelled);
            };
            if slot.messages.is_empty() || slot.weight.saturating_add(weight) <= cap {
                slot.messages.push_back((message, weight));
                slot.weight += weight;
                let wake_caller = state.wake_caller(self.job);
                let wake_paced = state.pacing != 0;
                drop(state);
                if wake_caller {
                    self.shared.ready.notify_one();
                }
                if wake_paced {
                    self.shared.pace.notify_all();
                }
                return Ok(());
            }
            state.sending += 1;
            state = self.shared.wait(state);
            state.sending -= 1;
        }
    }
}

impl<M> Drop for Sender<'_, M> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.busy -= 1;
        if let Some(slot) = Shared::slot_mut(&mut state, self.job) {
            slot.closed = true;
        }
        let wake_caller = state.wake_caller(self.job);
        let wake_paced = state.pacing != 0;
        drop(state);
        if wake_caller {
            self.shared.ready.notify_one();
        }
        if wake_paced {
            self.shared.pace.notify_all();
        }
    }
}

/// The caller's end of the queue of the job it is consuming.
pub(crate) struct Receiver<'a, M> {
    shared: &'a Shared<M>,
    job: usize,
}

impl<M> Receiver<'_, M> {
    /// The job's next message, waiting for it; `None` once the worker is done
    /// with the job and everything it sent has been taken — or when no worker
    /// is left to produce it at all.
    pub(crate) fn recv(&mut self) -> Option<M> {
        let mut state = self.shared.lock();
        loop {
            let live = state.live;
            let slot = Shared::slot_mut(&mut state, self.job)?;
            if let Some((message, weight)) = slot.messages.pop_front() {
                slot.weight -= weight;
                let wake_workers = state.sending != 0;
                let wake_paced = state.pacing != 0;
                drop(state);
                if wake_workers {
                    self.shared.changed.notify_all();
                }
                if wake_paced {
                    self.shared.pace.notify_all();
                }
                return Some(message);
            }
            if slot.closed || (!slot.claimed && live == 0) {
                return None;
            }
            state.receiving = true;
            state = self
                .shared
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            state.receiving = false;
        }
    }
}

/// Stops every worker when the caller's side ends, however it ends. A panic in
/// `consume` unwinds through the scope, which then waits for every worker: one
/// still waiting for room in a queue nobody reads any more would wait for ever.
struct CancelGuard<'a, M>(&'a Shared<M>);

impl<M> Drop for CancelGuard<'_, M> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.cancelled = true;
        drop(state);
        self.0.changed.notify_all();
        self.0.ready.notify_one();
        self.0.admission.notify_all();
        self.0.pace.notify_all();
    }
}

/// Counts a worker out when it exits, however it exits.
struct LiveGuard<'a, M>(&'a Shared<M>);

impl<M> Drop for LiveGuard<'_, M> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.live -= 1;
        drop(state);
        self.0.changed.notify_all();
        self.0.ready.notify_one();
        self.0.admission.notify_all();
        self.0.pace.notify_all();
    }
}

fn worker<M, P, S>(
    shared: &Shared<M>,
    width: Option<&(dyn Fn() -> usize + Sync)>,
    produce: &P,
    local: &mut S,
) where
    P: Fn(usize, &mut S, &mut Sender<'_, M>),
{
    loop {
        let job = {
            let mut state = shared.lock();
            loop {
                if state.cancelled || state.next >= shared.jobs {
                    return;
                }
                // One job is always let through, whatever the pace: a worker
                // waiting here is woken by a job ending, and with none in
                // hand there would be nothing left to wake it.
                let room = state.next < state.current + shared.window;
                if room && state.busy < width.map_or(usize::MAX, |pace| pace().max(1)) {
                    let job = state.next;
                    state.next += 1;
                    state.busy += 1;
                    if let Some(slot) = Shared::slot_mut(&mut state, job) {
                        slot.claimed = true;
                    }
                    break job;
                }
                if room {
                    state.pacing += 1;
                    state = shared
                        .pace
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.pacing -= 1;
                } else {
                    state.windowed += 1;
                    state = shared
                        .admission
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.windowed -= 1;
                }
            }
        };
        let mut sender = Sender { shared, job };
        produce(job, local, &mut sender);
    }
}

/// Runs `jobs` jobs on up to `workers` threads, handing each job's messages to
/// `consume` on the calling thread in job order.
///
/// `produce(job, sender)` runs on a worker and sends the job's output;
/// `consume(job, receiver)` runs on the caller and takes it. A job's queue holds
/// at most `cap` bytes (by the weights given to [`Sender::send`]) before its
/// worker waits, and workers are at most `window` jobs ahead of the one being
/// consumed. When `consume` fails, every worker is stopped and the error is
/// returned once they have all exited.
///
/// Returns `None`, having run nothing, when not one worker thread could be
/// started: the caller then does the work itself.
#[cfg(test)]
pub(crate) fn run<M, E, P, C>(
    jobs: usize,
    workers: usize,
    window: usize,
    cap: usize,
    produce: P,
    consume: C,
) -> Option<Result<(), E>>
where
    M: Send,
    P: Fn(usize, &mut Sender<'_, M>) + Sync,
    C: FnMut(usize, &mut Receiver<'_, M>) -> Result<(), E>,
{
    run_inner(
        jobs,
        workers,
        window,
        cap,
        None,
        (|| (), |job, _, tx| produce(job, tx)),
        consume,
    )
}

/// Runs ordered jobs with one reusable state object owned by each worker.
/// State is constructed on its worker and need not be Send or Sync.
#[cfg(any(feature = "compress", test))]
pub(crate) fn run_with_state<M, E, S, I, P, C>(
    jobs: usize,
    workers: usize,
    window: usize,
    cap: usize,
    initialize: I,
    produce: P,
    consume: C,
) -> Option<Result<(), E>>
where
    M: Send,
    I: Fn() -> S + Sync,
    P: Fn(usize, &mut S, &mut Sender<'_, M>) + Sync,
    C: FnMut(usize, &mut Receiver<'_, M>) -> Result<(), E>,
{
    run_inner(
        jobs,
        workers,
        window,
        cap,
        None,
        (initialize, produce),
        consume,
    )
}

/// Runs ordered jobs with the jobs in hand held to what `width` answers.
///
/// `width` is asked each time a worker is free to start a job, so its answer
/// may change while the run goes on. A job already started is finished at any
/// width; a narrower one holds back the jobs after it, and a wider one lets
/// them start the next time anything here changes — a message sent or taken,
/// a job ended — which is what wakes a waiting worker. An answer of zero is
/// taken as one. `width` runs on the workers, under this module's lock: it
/// must not wait on anything.
pub(crate) fn run_paced<M, E, P, C>(
    jobs: usize,
    workers: usize,
    window: usize,
    cap: usize,
    width: &(dyn Fn() -> usize + Sync),
    produce: P,
    consume: C,
) -> Option<Result<(), E>>
where
    M: Send,
    P: Fn(usize, &mut Sender<'_, M>) + Sync,
    C: FnMut(usize, &mut Receiver<'_, M>) -> Result<(), E>,
{
    run_inner(
        jobs,
        workers,
        window,
        cap,
        Some(width),
        (|| (), |job, _, tx| produce(job, tx)),
        consume,
    )
}

fn run_inner<M, E, S, I, P, C>(
    jobs: usize,
    workers: usize,
    window: usize,
    cap: usize,
    width: Option<&(dyn Fn() -> usize + Sync)>,
    work: (I, P),
    mut consume: C,
) -> Option<Result<(), E>>
where
    M: Send,
    I: Fn() -> S + Sync,
    P: Fn(usize, &mut S, &mut Sender<'_, M>) + Sync,
    C: FnMut(usize, &mut Receiver<'_, M>) -> Result<(), E>,
{
    let (initialize, produce) = work;
    let shared = Shared {
        state: Mutex::new(State {
            next: 0,
            busy: 0,
            current: 0,
            slots: VecDeque::new(),
            cancelled: false,
            live: 0,
            sending: 0,
            receiving: false,
            windowed: 0,
            pacing: 0,
        }),
        changed: Condvar::new(),
        ready: Condvar::new(),
        admission: Condvar::new(),
        pace: Condvar::new(),
        jobs,
        window: window.max(1),
        cap: cap.max(1),
    };
    std::thread::scope(|scope| {
        let mut started = 0usize;
        for index in 0..workers.max(1).min(jobs) {
            // Counted in before it starts, so that it is never seen as gone
            // before it has begun.
            shared.lock().live += 1;
            let spawned = std::thread::Builder::new()
                .name(format!("sevenz-folder-{index}"))
                .spawn_scoped(scope, || {
                    // Count this worker out even if state construction panics.
                    let _live = LiveGuard(&shared);
                    let mut local = initialize();
                    worker(&shared, width, &produce, &mut local);
                });
            if spawned.is_ok() {
                started += 1;
            } else {
                shared.lock().live -= 1;
                break;
            }
        }
        if started == 0 {
            return None;
        }
        // By the end of the loop below every job has been consumed or passed
        // over, so there is nothing left for a worker to do either way.
        let _cancel = CancelGuard(&shared);
        let mut outcome = Ok(());
        for job in 0..jobs {
            let mut receiver = Receiver {
                shared: &shared,
                job,
            };
            let result = consume(job, &mut receiver);
            let mut state = shared.lock();
            // Whatever the caller left unread goes with the slot, and the
            // worker still filling it is told so at its next send.
            state.slots.pop_front();
            state.current += 1;
            if result.is_err() {
                state.cancelled = true;
            }
            let wake_senders = state.sending != 0;
            let wake_windowed = state.windowed != 0;
            let wake_paced = state.pacing != 0;
            drop(state);
            if let Err(error) = result {
                // The guard above wakes every worker on the way out.
                outcome = Err(error);
                break;
            }
            if wake_senders {
                shared.changed.notify_all();
            }
            if wake_windowed {
                // Advancing one job opens exactly one place in the fixed
                // window. The worker woken takes it, unless one that never
                // slept has, or the pace holds it back: it then waits for
                // the pace instead, and the place for whichever worker the
                // pace lets through first.
                shared.admission.notify_one();
            }
            if wake_paced {
                shared.pace.notify_all();
            }
        }
        Some(outcome)
    })
}

/// A sink for one job's messages: [`Sender`] for ordered jobs,
/// [`UnorderedSender`] for unordered ones.
pub(crate) trait JobSender<M> {
    /// Queues `message`, which weighs `weight`, waiting for room; `Err` when
    /// the job is cancelled.
    fn send(&mut self, message: M, weight: usize) -> Result<(), Cancelled>;
}

impl<M> JobSender<M> for Sender<'_, M> {
    fn send(&mut self, message: M, weight: usize) -> Result<(), Cancelled> {
        Sender::send(self, message, weight)
    }
}

/// What the caller of [`run_unordered`] says after each message it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Go on.
    Go,
    /// Start no job after `job`, and cancel every job after it that has
    /// started; the jobs before it run to their end.
    HaltAfter(usize),
    /// Cancel every job.
    Stop,
}

/// What an unordered run's queue holds: a job's message, or the end of a
/// job, which its sender's drop queues however the job ended.
enum Item<M> {
    Message(usize, M, usize),
    Closed(usize),
}

struct UnorderedState<M> {
    /// The next job a worker will claim.
    next: usize,
    /// Jobs at or after this are not started, and cancelled if started.
    limit: usize,
    /// Jobs claimed and not yet closed.
    busy: usize,
    /// Workers that have not exited.
    live: usize,
    /// The caller is asleep on `ready`, and nothing has woken it yet.
    receiving: bool,
    /// Workers asleep on `workers`.
    waiting: usize,
    queue: VecDeque<Item<M>>,
    /// What each job has queued, by the weights its sends gave.
    weights: Vec<usize>,
    /// What every job together has queued.
    queued: usize,
    /// Jobs claimed whose end the caller has not taken from the queue.
    /// Unlike `busy`, this still counts a job that has ended while what it
    /// sent waits.
    unread: usize,
}

impl<M> UnorderedState<M> {
    /// Whether `job` may queue a message of `weight`: within `cap` for the
    /// job, and within `total` for the run, whichever jobs sent what is
    /// queued and whether or not they have ended. A message too big for
    /// either is let through where nothing else counts against that bound.
    fn has_room(&self, job: usize, weight: usize, cap: usize, total: usize) -> bool {
        let fits =
            |queued: usize, bound: usize| queued == 0 || queued.saturating_add(weight) <= bound;
        fits(self.weights[job], cap) && fits(self.queued, total)
    }

    /// Whether another job may start: at most `width` running, and at most
    /// `unread` of which the caller has yet to hear the end.
    fn may_start(&self, width: usize, unread: usize) -> bool {
        // One job is always let through, whatever the pace.
        self.busy < width.max(1) && self.unread < unread
    }
}

struct UnorderedShared<M> {
    state: Mutex<UnorderedState<M>>,
    /// The caller waits here for an item.
    ready: Condvar,
    /// Workers wait here for room in their job's queue or for a job.
    workers: Condvar,
    jobs: usize,
    /// The most one job queues.
    cap: usize,
    /// The most all jobs queue together: `cap` for each worker.
    total: usize,
    /// The most jobs started and not heard to their end: one running and one
    /// ended for each worker.
    unread: usize,
}

impl<M> UnorderedShared<M> {
    fn lock(&self) -> MutexGuard<'_, UnorderedState<M>> {
        // No caller code runs under this lock except the pace, as in the
        // ordered run, so a poisoned lock leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn halt_after(&self, last: Option<usize>) {
        let mut state = self.lock();
        let limit = last.map_or(0, |job| job.saturating_add(1));
        state.limit = state.limit.min(limit);
        drop(state);
        self.workers.notify_all();
        self.ready.notify_one();
    }
}

/// A worker's end of one job of an unordered run.
pub(crate) struct UnorderedSender<'a, M> {
    shared: &'a UnorderedShared<M>,
    job: usize,
}

impl<M> JobSender<M> for UnorderedSender<'_, M> {
    /// Queues `message`, waiting while the job or the run has no room for it;
    /// see [`UnorderedState::has_room`].
    fn send(&mut self, message: M, weight: usize) -> Result<(), Cancelled> {
        let mut state = self.shared.lock();
        loop {
            if self.job >= state.limit {
                return Err(Cancelled);
            }
            if state.has_room(self.job, weight, self.shared.cap, self.shared.total) {
                state.weights[self.job] = state.weights[self.job].saturating_add(weight);
                state.queued = state.queued.saturating_add(weight);
                state
                    .queue
                    .push_back(Item::Message(self.job, message, weight));
                let wake_caller = std::mem::take(&mut state.receiving);
                drop(state);
                if wake_caller {
                    self.shared.ready.notify_one();
                }
                return Ok(());
            }
            state.waiting += 1;
            state = self
                .shared
                .workers
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            state.waiting -= 1;
        }
    }
}

impl<M> Drop for UnorderedSender<'_, M> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.busy -= 1;
        state.queue.push_back(Item::Closed(self.job));
        let wake_caller = std::mem::take(&mut state.receiving);
        let wake_workers = state.waiting != 0;
        drop(state);
        if wake_caller {
            self.shared.ready.notify_one();
        }
        // A job ending frees a place under the pace.
        if wake_workers {
            self.shared.workers.notify_all();
        }
    }
}

/// Cancels every job when the caller's side ends, however it ends.
struct UnorderedCancel<'a, M>(&'a UnorderedShared<M>);

impl<M> Drop for UnorderedCancel<'_, M> {
    fn drop(&mut self) {
        self.0.halt_after(None);
    }
}

/// Counts a worker out when it exits, however it exits.
struct UnorderedLive<'a, M>(&'a UnorderedShared<M>);

impl<M> Drop for UnorderedLive<'_, M> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.live -= 1;
        drop(state);
        self.0.ready.notify_one();
        self.0.workers.notify_all();
    }
}

/// Runs `jobs` jobs on up to `workers` threads, handing every message to
/// `consume` on the calling thread as it arrives, whichever job sent it.
///
/// Jobs are claimed in index order, at most `width()` in hand at once (asked
/// as each is about to start, as [`run_paced`] does). A job's messages reach
/// `consume` in the order the job sent them, and after its last one
/// `consume(job, None)`, once for every job that started; messages of
/// different jobs interleave. A job holds at most `cap` (by the weights given
/// to its sends) between its worker and the caller, and the run at most `cap`
/// for each worker, jobs that have ended with messages still queued included.
/// At most two jobs a worker are started and not yet heard to their end. So
/// what the run holds is bounded by its workers, whatever the jobs produce
/// and however slowly the caller takes it.
///
/// `consume` steers the run with its [`Flow`]: once it halts after a job,
/// nothing reaches it from a later job, and the run returns once every worker
/// has exited. Returns how many jobs were started, or `None`, having run
/// nothing, when not one worker thread could be started.
pub(crate) fn run_unordered<M, P, C>(
    jobs: usize,
    workers: usize,
    cap: usize,
    width: &(dyn Fn() -> usize + Sync),
    produce: P,
    mut consume: C,
) -> Option<usize>
where
    M: Send,
    P: Fn(usize, &mut UnorderedSender<'_, M>) + Sync,
    C: FnMut(usize, Option<M>) -> Flow,
{
    let cap = cap.max(1);
    let most = workers.max(1).min(jobs.max(1));
    let shared = UnorderedShared {
        state: Mutex::new(UnorderedState {
            next: 0,
            limit: jobs,
            busy: 0,
            live: 0,
            receiving: false,
            waiting: 0,
            queue: VecDeque::new(),
            weights: vec![0; jobs],
            queued: 0,
            unread: 0,
        }),
        ready: Condvar::new(),
        workers: Condvar::new(),
        jobs,
        cap,
        total: cap.saturating_mul(most),
        unread: most.saturating_mul(2),
    };
    let worker = || {
        let _live = UnorderedLive(&shared);
        loop {
            let job = {
                let mut state = shared.lock();
                loop {
                    if state.next >= state.limit.min(shared.jobs) {
                        return;
                    }
                    if state.may_start(width(), shared.unread) {
                        let job = state.next;
                        state.next += 1;
                        state.busy += 1;
                        state.unread += 1;
                        break job;
                    }
                    state.waiting += 1;
                    state = shared
                        .workers
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.waiting -= 1;
                }
            };
            let mut sender = UnorderedSender {
                shared: &shared,
                job,
            };
            produce(job, &mut sender);
        }
    };
    std::thread::scope(|scope| {
        let mut started = 0usize;
        for index in 0..workers.max(1).min(jobs) {
            shared.lock().live += 1;
            let spawned = std::thread::Builder::new()
                .name(format!("sevenz-folder-{index}"))
                .spawn_scoped(scope, worker);
            if spawned.is_ok() {
                started += 1;
            } else {
                shared.lock().live -= 1;
                break;
            }
        }
        if started == 0 {
            return None;
        }
        let _cancel = UnorderedCancel(&shared);
        loop {
            let (item, wake_workers) = {
                let mut state = shared.lock();
                let item = loop {
                    if let Some(item) = state.queue.pop_front() {
                        match &item {
                            Item::Message(job, _, weight) => {
                                state.weights[*job] -= *weight;
                                state.queued -= *weight;
                            }
                            Item::Closed(_) => state.unread -= 1,
                        }
                        break Some(item);
                    }
                    let unclaimed = state.next < state.limit.min(shared.jobs);
                    if state.busy == 0 && (!unclaimed || state.live == 0) {
                        break None;
                    }
                    state.receiving = true;
                    state = shared
                        .ready
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.receiving = false;
                };
                (item, state.waiting != 0)
            };
            let Some(item) = item else {
                break;
            };
            // Taking a message makes room in its job's queue and the run's,
            // and hearing a job's end makes room for another job.
            if wake_workers {
                shared.workers.notify_all();
            }
            let (job, message) = match item {
                Item::Message(job, message, _) => (job, Some(message)),
                Item::Closed(job) => (job, None),
            };
            if job >= shared.lock().limit {
                continue;
            }
            match consume(job, message) {
                Flow::Go => {}
                Flow::HaltAfter(last) => shared.halt_after(Some(last)),
                Flow::Stop => shared.halt_after(None),
            }
        }
        let next = shared.lock().next;
        Some(next)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Barrier,
        atomic::{AtomicIsize, AtomicUsize, Ordering},
    };

    use super::*;

    #[test]
    fn unordered_jobs_run_side_by_side_and_each_keeps_its_own_order() {
        // Every job waits at the barrier before it sends anything, so the
        // run returns at all only if all four were in hand at once.
        let together = Barrier::new(4);
        let mut pieces = vec![Vec::new(); 4];
        let mut closed = [false; 4];
        let started = run_unordered::<(usize, usize), _, _>(
            4,
            4,
            2,
            &|| 4,
            |job, tx| {
                together.wait();
                for piece in 0..10 {
                    if tx.send((job, piece), 1).is_err() {
                        return;
                    }
                }
            },
            |job, message| {
                match message {
                    Some((from, piece)) => {
                        assert_eq!(from, job);
                        assert!(!closed[job]);
                        pieces[job].push(piece);
                    }
                    None => closed[job] = true,
                }
                Flow::Go
            },
        );
        assert_eq!(started, Some(4));
        assert!(closed.iter().all(|&closed| closed));
        for got in pieces {
            assert_eq!(got, (0..10).collect::<Vec<_>>());
        }
    }

    #[test]
    fn an_unordered_job_never_queues_more_than_its_cap() {
        let queued: Vec<AtomicIsize> = (0..6).map(|_| AtomicIsize::new(0)).collect();
        let peak = AtomicIsize::new(0);
        let cap = 3;
        let started = run_unordered::<usize, _, _>(
            6,
            3,
            cap,
            &|| 3,
            |job, tx| {
                for _ in 0..40 {
                    if tx.send(job, 1).is_err() {
                        return;
                    }
                    let now = queued[job].fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                }
            },
            |job, message| {
                if message.is_some() {
                    // A count can go below zero for a moment when the caller
                    // takes a message before its worker has counted it in.
                    queued[job].fetch_sub(1, Ordering::SeqCst);
                }
                Flow::Go
            },
        );
        assert_eq!(started, Some(6));
        // Counted in after its send and out when the caller has it, so the
        // one message the caller has taken and not yet counted out is the
        // most it can be over.
        assert!(peak.load(Ordering::SeqCst) <= cap as isize + 1);
    }

    /// What ended jobs left queued counts against the run as what running
    /// ones have queued does, and so do the ended jobs themselves.
    #[test]
    fn an_ended_unordered_job_counts_until_the_caller_has_heard_it() {
        let mut state = UnorderedState::<()> {
            next: 4,
            limit: 10,
            busy: 0,
            live: 2,
            receiving: false,
            waiting: 0,
            queue: VecDeque::new(),
            weights: vec![0; 10],
            queued: 0,
            unread: 0,
        };
        assert!(state.may_start(2, 4));
        // Two jobs have ended with their queues full; none is running.
        state.weights[0] = 3;
        state.weights[1] = 3;
        state.queued = 6;
        state.unread = 2;
        assert!(state.may_start(2, 4));
        assert!(!state.has_room(2, 1, 3, 6), "the run is full");
        // The caller takes one message of job 0.
        state.weights[0] = 2;
        state.queued = 5;
        assert!(state.has_room(2, 1, 3, 6));
        assert!(!state.has_room(2, 2, 3, 6));
        assert!(!state.has_room(1, 1, 3, 6), "the job is full");
        // Jobs that sent nothing are held too, until they are heard.
        state.unread = 4;
        assert!(!state.may_start(2, 4));
        state.unread = 3;
        assert!(state.may_start(2, 4));
        state.busy = 2;
        assert!(!state.may_start(2, 4));
        // Something bigger than the run's bound goes through on its own.
        state.weights = vec![0; 10];
        state.queued = 0;
        assert!(state.has_room(2, 100, 3, 6));
    }

    /// With the caller busy on its first message, jobs that end leave their
    /// messages queued; the run still queues no more than its bound, and
    /// starts no more jobs than it may leave unheard.
    #[test]
    fn a_slow_caller_bounds_what_every_unordered_job_together_queues() {
        const WORKERS: usize = 3;
        const CAP: usize = 2;
        let sent = Mutex::new(0usize);
        let filled = Condvar::new();
        let queued = AtomicIsize::new(0);
        let peak = AtomicIsize::new(0);
        // Jobs started and ends heard, counted under one lock so that their
        // difference is of one moment.
        let counts = Mutex::new((0usize, 0usize));
        let unheard = AtomicUsize::new(0);
        let mut first = true;
        let mut messages = 0;
        let ran = run_unordered::<(), _, _>(
            200,
            WORKERS,
            CAP,
            &|| WORKERS,
            |_, tx| {
                {
                    let mut counts = counts.lock().unwrap();
                    counts.0 += 1;
                    unheard.fetch_max(counts.0 - counts.1, Ordering::SeqCst);
                }
                for _ in 0..CAP {
                    if tx.send((), 1).is_err() {
                        return;
                    }
                    let now = queued.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    *sent.lock().unwrap() += 1;
                    filled.notify_all();
                }
            },
            |_, message| {
                if message.is_none() {
                    counts.lock().unwrap().1 += 1;
                    return Flow::Go;
                }
                if std::mem::take(&mut first) {
                    // Every place in the run's queue is taken before the
                    // caller goes on: the one message it holds and a full
                    // queue behind it.
                    let mut sent = sent.lock().unwrap();
                    while *sent < WORKERS * CAP + 1 {
                        sent = filled.wait(sent).unwrap();
                    }
                }
                messages += 1;
                queued.fetch_sub(1, Ordering::SeqCst);
                Flow::Go
            },
        );
        assert_eq!(ran, Some(200));
        assert_eq!(messages, 200 * CAP);
        // The caller counts a message out after it has left the queue, so it
        // can be one over.
        assert!(peak.load(Ordering::SeqCst) <= (WORKERS * CAP + 1) as isize);
        // Likewise for an end it has taken and not yet counted.
        assert!(unheard.load(Ordering::SeqCst) <= 2 * WORKERS + 1);
    }

    /// Workers waiting for room in the run's queue are woken and sent home
    /// when the caller stops.
    #[test]
    fn stopping_wakes_workers_waiting_for_the_runs_room() {
        let sent = Mutex::new(0usize);
        let filled = Condvar::new();
        let started = run_unordered::<(), _, _>(
            100,
            2,
            1,
            &|| 2,
            |_, tx| {
                if tx.send((), 1).is_ok() {
                    *sent.lock().unwrap() += 1;
                    filled.notify_all();
                }
            },
            |_, _| {
                let mut sent = sent.lock().unwrap();
                while *sent < 3 {
                    sent = filled.wait(sent).unwrap();
                }
                Flow::Stop
            },
        );
        assert!(started.is_some_and(|started| started <= 5));
    }

    #[test]
    fn halting_after_a_job_cancels_the_later_ones_and_finishes_the_earlier() {
        // Job 2 fails at once. Jobs 0 and 1 wait at the barrier until the
        // caller has heard job 2 fail, so they are still running when it
        // does, and must still run to their end. Every later job sends for as
        // long as it is let, and is cancelled.
        let halted = Barrier::new(3);
        let mut seen = [0usize; 8];
        let mut closed = [false; 8];
        let started = run_unordered::<usize, _, _>(
            8,
            4,
            1,
            &|| 4,
            |job, tx| match job {
                2 => {
                    let _ = tx.send(usize::MAX, 1);
                }
                0 | 1 => {
                    halted.wait();
                    for _ in 0..5 {
                        if tx.send(job, 1).is_err() {
                            return;
                        }
                    }
                }
                _ => while tx.send(job, 1).is_ok() {},
            },
            |job, message| {
                match message {
                    Some(usize::MAX) => {
                        assert_eq!(job, 2);
                        // The workers of jobs 0 and 1 may go on now.
                        halted.wait();
                        return Flow::HaltAfter(2);
                    }
                    Some(from) => {
                        assert_eq!(from, job);
                        seen[from] += 1;
                    }
                    None => closed[job] = true,
                }
                Flow::Go
            },
        );
        assert!(started.is_some());
        assert_eq!(&seen[..3], &[5, 5, 0]);
        assert!(closed[0] && closed[1] && closed[2]);
        // Nothing of a later job is heard once the run halted, so none is
        // heard to close.
        assert!(closed[3..].iter().all(|&closed| !closed));
    }

    #[test]
    fn stopping_an_unordered_run_returns_once_every_worker_has_exited() {
        let started = run_unordered::<usize, _, _>(
            100,
            4,
            2,
            &|| 4,
            |job, tx| while tx.send(job, 1).is_ok() {},
            |_, _| Flow::Stop,
        );
        assert!(started.is_some_and(|started| started <= 4));
    }

    #[test]
    fn the_pace_bounds_how_many_unordered_jobs_are_in_hand() {
        for width in [1, 2, 3] {
            let active = AtomicUsize::new(0);
            let peak = AtomicUsize::new(0);
            let started = run_unordered::<usize, _, _>(
                24,
                4,
                2,
                &|| width,
                |job, tx| {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    for _ in 0..4 {
                        if tx.send(job, 1).is_err() {
                            break;
                        }
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                },
                |_, _| Flow::Go,
            );
            assert_eq!(started, Some(24));
            assert!(peak.load(Ordering::SeqCst) <= width, "width {width}");
        }
    }

    #[test]
    fn worker_local_state_is_reused_and_dropped_after_cancellation() {
        use std::{cell::Cell, rc::Rc};
        struct Local<'a> {
            owner: std::thread::ThreadId,
            calls: Rc<Cell<usize>>,
            dropped: &'a AtomicUsize,
        }
        impl Drop for Local<'_> {
            fn drop(&mut self) {
                assert_eq!(self.owner, std::thread::current().id());
                self.dropped.fetch_add(1, Ordering::SeqCst);
            }
        }
        let created = AtomicUsize::new(0);
        let dropped = AtomicUsize::new(0);
        let mut seen = std::collections::HashMap::new();
        let result = run_with_state::<_, (), _, _, _, _>(
            64,
            4,
            8,
            1,
            || {
                created.fetch_add(1, Ordering::SeqCst);
                Local {
                    owner: std::thread::current().id(),
                    calls: Rc::new(Cell::new(0)),
                    dropped: &dropped,
                }
            },
            |job, local, tx| {
                assert_eq!(local.owner, std::thread::current().id());
                local.calls.set(local.calls.get() + 1);
                let _ = tx.send((job, local.owner, local.calls.get()), 1);
            },
            |job, rx| {
                let (from, owner, call) = rx.recv().unwrap();
                assert_eq!(from, job);
                let previous = seen.entry(owner).or_insert(0);
                assert_eq!(call, *previous + 1);
                *previous = call;
                if job == 15 { Err(()) } else { Ok(()) }
            },
        );
        assert!(matches!(result, Some(Err(()))));
        assert!(seen.values().any(|&calls| calls > 1));
        assert!(created.load(Ordering::SeqCst) <= 4);
        assert_eq!(
            created.load(Ordering::SeqCst),
            dropped.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn a_panicking_state_constructor_does_not_leave_the_caller_waiting() {
        let result = std::panic::catch_unwind(|| {
            run_with_state::<(), (), (), _, _, _>(
                4,
                1,
                2,
                1,
                || panic!("state construction failed"),
                |_, _, _| unreachable!(),
                |_, rx| {
                    assert!(rx.recv().is_none());
                    Ok(())
                },
            )
        });
        assert!(result.is_err());
    }

    #[test]
    fn output_arrives_in_job_order() {
        let mut seen = Vec::new();
        let outcome = run::<(usize, usize), (), _, _>(
            64,
            4,
            8,
            1 << 10,
            |job, tx| {
                for piece in 0..(job % 5) + 1 {
                    if tx.send((job, piece), 100).is_err() {
                        return;
                    }
                }
            },
            |job, rx| {
                let mut piece = 0;
                while let Some((from, n)) = rx.recv() {
                    assert_eq!((from, n), (job, piece));
                    piece += 1;
                }
                assert_eq!(piece, (job % 5) + 1);
                seen.push(job);
                Ok(())
            },
        );
        assert!(matches!(outcome, Some(Ok(()))));
        assert_eq!(seen, (0..64).collect::<Vec<_>>());
    }

    #[test]
    fn staging_never_exceeds_the_window_times_the_cap() {
        // Every job sends far more than its cap. What the workers hold at any
        // moment is bounded by the window and the cap, whatever the caller's
        // pace; the caller checks the bound each time it takes a message.
        let staged = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let (window, cap, weight, workers) = (3, 4, 1, 3);
        let outcome = run::<usize, (), _, _>(
            12,
            workers,
            window,
            cap,
            |job, tx| {
                for _ in 0..50 {
                    let now = staged.fetch_add(weight, Ordering::SeqCst) + weight;
                    peak.fetch_max(now, Ordering::SeqCst);
                    if tx.send(job, weight).is_err() {
                        staged.fetch_sub(weight, Ordering::SeqCst);
                        return;
                    }
                }
            },
            |_, rx| {
                while rx.recv().is_some() {
                    staged.fetch_sub(weight, Ordering::SeqCst);
                }
                Ok(())
            },
        );
        assert!(matches!(outcome, Some(Ok(()))));
        // The counter runs ahead of the queues by at most one message per
        // worker (counted in, its send still waiting) and one on the caller
        // (taken from its queue, not yet counted out).
        assert!(peak.load(Ordering::SeqCst) <= window * cap + workers + 1);
    }

    #[test]
    fn a_failing_consumer_stops_every_worker() {
        let produced = AtomicUsize::new(0);
        let outcome = run::<usize, &'static str, _, _>(
            10_000,
            4,
            8,
            16,
            |job, tx| {
                produced.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(job, 1);
            },
            |job, rx| {
                while rx.recv().is_some() {}
                if job == 5 { Err("stop") } else { Ok(()) }
            },
        );
        assert!(matches!(outcome, Some(Err("stop"))));
        // Nothing past the window of the failing job was claimed.
        assert!(produced.load(Ordering::SeqCst) <= 6 + 8);
    }

    #[test]
    fn a_panicking_worker_does_not_leave_the_caller_waiting() {
        let result = std::panic::catch_unwind(|| {
            run::<usize, (), _, _>(
                4,
                1,
                2,
                16,
                |job, tx| {
                    if job == 1 {
                        panic!("worker failure");
                    }
                    let _ = tx.send(job, 1);
                },
                |_, rx| {
                    while rx.recv().is_some() {}
                    Ok(())
                },
            )
        });
        // The scope re-raises the worker's panic once the caller has seen the
        // job end and moved on; what matters is that it returns at all.
        assert!(result.is_err());
    }

    #[test]
    fn a_panicking_consumer_does_not_leave_its_workers_waiting() {
        // Every job sends for as long as it is let, so each worker ends up
        // waiting for room in a queue that only the caller can empty.
        let result = std::panic::catch_unwind(|| {
            run::<usize, (), _, _>(
                8,
                4,
                4,
                2,
                |job, tx| while tx.send(job, 1).is_ok() {},
                |_, rx| {
                    let _ = rx.recv();
                    panic!("consumer failure");
                },
            )
        });
        // The scope joins every worker before it lets the panic out, so
        // returning at all is the workers having been told to stop.
        assert!(result.is_err());
    }

    #[test]
    fn a_message_too_heavy_for_its_stage_holds_its_worker() {
        // Job 0 sends two light messages and then one heavier than the stage
        // has room for beside them. That one is taken only once the caller
        // has emptied the stage, so the worker cannot have begun job 1 while
        // the second light message is still unread.
        let begun = AtomicUsize::new(0);
        let outcome = run::<u32, (), _, _>(
            2,
            1,
            2,
            4,
            |job, tx| {
                begun.fetch_max(job, Ordering::SeqCst);
                if job == 0 {
                    for message in [1, 2] {
                        let _ = tx.send(message, 1);
                    }
                    let _ = tx.send(3, 100);
                }
            },
            |job, rx| {
                if job == 0 {
                    assert_eq!(rx.recv(), Some(1));
                    assert_eq!(begun.load(Ordering::SeqCst), 0);
                    assert_eq!(rx.recv(), Some(2));
                    assert_eq!(rx.recv(), Some(3));
                }
                assert_eq!(rx.recv(), None);
                Ok(())
            },
        );
        assert!(matches!(outcome, Some(Ok(()))));
    }

    #[test]
    fn the_pace_bounds_how_many_jobs_are_in_hand_at_once() {
        for width in [0, 1, 2, 3] {
            let active = AtomicUsize::new(0);
            let peak = AtomicUsize::new(0);
            let mut seen = Vec::new();
            let outcome = run_paced::<usize, (), _, _>(
                40,
                4,
                8,
                4,
                &|| width,
                |job, tx| {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    for _ in 0..6 {
                        if tx.send(job, 1).is_err() {
                            break;
                        }
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                },
                |job, rx| {
                    let mut pieces = 0;
                    while let Some(from) = rx.recv() {
                        assert_eq!(from, job);
                        pieces += 1;
                    }
                    assert_eq!(pieces, 6);
                    seen.push(job);
                    Ok(())
                },
            );
            assert!(matches!(outcome, Some(Ok(()))));
            assert_eq!(seen, (0..40).collect::<Vec<_>>());
            // A job is counted out here before its worker gives it up, so the
            // count never runs ahead of the jobs in hand.
            assert!(peak.load(Ordering::SeqCst) <= width.max(1), "width {width}");
        }
    }

    #[test]
    fn a_pace_widened_mid_run_lets_the_jobs_after_it_start_together() {
        // The jobs from `PAIRED` on each wait for another to be in hand with
        // them before they send anything. At a width of one that never
        // happens: the first of them is alone until the caller, reaching the
        // job before it, widens the run to two.
        const PAIRED: usize = 4;
        let width = AtomicUsize::new(1);
        let together = Barrier::new(2);
        let mut seen = Vec::new();
        let outcome = run_paced::<usize, (), _, _>(
            8,
            4,
            4,
            16,
            &|| width.load(Ordering::SeqCst),
            |job, tx| {
                if job >= PAIRED {
                    together.wait();
                }
                let _ = tx.send(job, 1);
            },
            |job, rx| {
                assert_eq!(rx.recv(), Some(job));
                assert_eq!(rx.recv(), None);
                if job + 1 == PAIRED {
                    width.store(2, Ordering::SeqCst);
                }
                seen.push(job);
                Ok(())
            },
        );
        assert!(matches!(outcome, Some(Ok(()))));
        assert_eq!(seen, (0..8).collect::<Vec<_>>());
    }

    /// A heap-owning message that counts itself out, so that a message left
    /// in a queue is seen to be freed and not leaked or freed twice.
    struct Counted<'a> {
        bytes: Vec<u8>,
        dropped: &'a AtomicUsize,
    }

    impl Drop for Counted<'_> {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Workers sleep for two reasons here, the window and the pace, and the
    /// pace changes with every answer: a wake-up given to the wrong one, or
    /// skipped because nobody seemed to be waiting, would leave the run
    /// waiting for ever.
    #[test]
    fn a_pace_that_never_settles_strands_no_worker() {
        for window in [1, 2, 9] {
            let asked = AtomicUsize::new(0);
            let mut seen = Vec::new();
            let outcome = run_paced::<usize, (), _, _>(
                2_000,
                6,
                window,
                2,
                &|| asked.fetch_add(1, Ordering::Relaxed) % 7,
                |job, tx| {
                    for piece in 0..job % 4 {
                        if tx.send(piece, 1).is_err() {
                            return;
                        }
                    }
                },
                |job, rx| {
                    let mut pieces = 0;
                    while let Some(piece) = rx.recv() {
                        assert_eq!(piece, pieces);
                        pieces += 1;
                    }
                    assert_eq!(pieces, job % 4);
                    seen.push(job);
                    Ok(())
                },
            );
            assert_eq!(outcome, Some(Ok(())));
            assert!(seen.iter().copied().eq(0..2_000), "window {window}");
        }
    }

    #[test]
    fn a_job_the_caller_moves_past_unread_frees_what_it_queued() {
        // The caller takes one message of every job and moves on, leaving
        // the rest in the slot and its worker mid-send; the worker is told at
        // its next send. At every width, everything made is freed once.
        for workers in 2..=4 {
            let made = AtomicUsize::new(0);
            let dropped = AtomicUsize::new(0);
            let cancelled = AtomicUsize::new(0);
            let outcome = run::<Counted<'_>, (), _, _>(
                24,
                workers,
                workers * 2,
                3,
                |job, tx| {
                    for piece in 0..16u8 {
                        made.fetch_add(1, Ordering::SeqCst);
                        let message = Counted {
                            bytes: vec![piece; 64 + job],
                            dropped: &dropped,
                        };
                        if tx.send(message, 1).is_err() {
                            cancelled.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    }
                },
                |job, rx| {
                    let first = rx.recv().unwrap();
                    assert_eq!(first.bytes, vec![0; 64 + job]);
                    Ok(())
                },
            );
            assert!(matches!(outcome, Some(Ok(()))), "{workers} workers");
            assert_eq!(
                made.load(Ordering::SeqCst),
                dropped.load(Ordering::SeqCst),
                "{workers} workers"
            );
            assert!(cancelled.load(Ordering::SeqCst) > 0, "{workers} workers");
        }
    }

    #[test]
    fn a_failure_mid_run_stops_every_width_and_frees_every_queued_message() {
        for workers in 2..=4 {
            let made = AtomicUsize::new(0);
            let dropped = AtomicUsize::new(0);
            let outcome = run::<Counted<'_>, usize, _, _>(
                64,
                workers,
                workers * 2,
                8,
                |job, tx| {
                    loop {
                        made.fetch_add(1, Ordering::SeqCst);
                        let message = Counted {
                            bytes: vec![job as u8; 256],
                            dropped: &dropped,
                        };
                        if tx.send(message, 1).is_err() {
                            return;
                        }
                        if job % 3 != 0 {
                            // Jobs off the multiple of three end on their own.
                            return;
                        }
                    }
                },
                |job, rx| {
                    // Never ends a job of the multiple of three: it fails there
                    // after taking a few, with its worker still sending.
                    for _ in 0..4 {
                        let message = rx.recv().unwrap();
                        assert_eq!(message.bytes[0], job as u8);
                        if job % 3 != 0 {
                            break;
                        }
                    }
                    if job == 9 { Err(job) } else { Ok(()) }
                },
            );
            assert!(matches!(outcome, Some(Err(9))), "{workers} workers");
            assert_eq!(
                made.load(Ordering::SeqCst),
                dropped.load(Ordering::SeqCst),
                "{workers} workers"
            );
        }
    }

    #[test]
    fn a_consumer_dropping_its_receiver_early_does_not_strand_a_worker() {
        // The caller drops every receiver without reading at all, while a
        // worker of each width sends more than the cap holds.
        for workers in 2..=4 {
            let made = AtomicUsize::new(0);
            let dropped = AtomicUsize::new(0);
            let outcome = run::<Counted<'_>, (), _, _>(
                16,
                workers,
                workers,
                2,
                |job, tx| {
                    for _ in 0..8 {
                        made.fetch_add(1, Ordering::SeqCst);
                        let message = Counted {
                            bytes: vec![job as u8; 32],
                            dropped: &dropped,
                        };
                        if tx.send(message, 1).is_err() {
                            return;
                        }
                    }
                },
                |_, _| Ok(()),
            );
            assert!(matches!(outcome, Some(Ok(()))), "{workers} workers");
            assert_eq!(
                made.load(Ordering::SeqCst),
                dropped.load(Ordering::SeqCst),
                "{workers} workers"
            );
        }
    }
}
