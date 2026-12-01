/**
 * Reads wheel events as swipes. The rules and values are those of the calibration page
 * that the owner accepted on 2026-11-30. "Unlike the page" marks each of the seven
 * differences.
 *
 * A step is an event with a deltaY. The lift is an event with deltaY 0 and deltaX 0
 * after a step. No documentation that we have says what it means. That the finger
 * leaves at this event is confirmed on the owner's touchpad only: each of the 96 lifts
 * that a coast-out step follows sits between the finger's steps and the coast-out, the
 * steps that the system sends after the finger leaves. After a still hold, it comes
 * with no coast-out. Other computers may not send it.
 *
 * Chrome can join coast-out steps into one late event. The recordings show this for
 * gaps of up to about 47 ms. For longer gaps, it is an assumption.
 */

/** What a wheel event means. */
export type SwipeReading =
  | 'new-swipe' // the first step of a new movement
  | 'hand' // the finger moves
  | 'hand-mouse' // as 'hand', for a step in line mode or equal to the swipe's first
  | 'brake' // the finger slowed down fast; also the coast-out of a brake held at the lift
  | 'let-go' // coast-out, told by the lift or, without the signal, by the speed
  | 'lift'; // the finger left the touchpad, as above

const LINE_MODE = 1; // deltaMode value: the delta is in lines
const LINE_PX = 16; // px: one line
const TIME_PARTS = 1000; // parts of 1 ms: a time difference is rounded to one part
const MIN_MS = 1; // ms: a shorter time counts as this long when it gives a speed or a distance
const TIE = 1e-9; // px or px/ms: floating-point error, which must not decide a comparison
const MAX_STEPS = 128; // steps: the most that are kept, so the work per event is bounded
const GESTURE_GAP_MS = 160; // ms: after a longer time without a step, a new swipe starts
const COAST_GAP_MS = 500; // ms: after the lift, this gap counts instead, unless the known coast-out would have moved less than DROP_PX
const WINDOW_MS = 50; // ms: the time over which the speed is read, and the shortest fall that is a let-go
const BRAKE_LOSS = 0.5; // share: losing this much speed within one window is a brake
const STEADY_BAND = 0.2; // share: with the signal, a larger rise ends a brake; without it, a let-go is further below the push speed
const PUSH_BAND = STEADY_BAND / 2; // share: a fall starts at the last step that is at most this far below the push speed
const FALL_STEPS = 2; // steps: without the signal, a let-go needs this many falling steps in a row
const SURE_FALL_MS = 2 * WINDOW_MS; // ms: in a fall this long, EARLY_LOSS no longer applies
const EARLY_LOSS = 0.6 * BRAKE_LOSS; // share: until then, a let-go has lost less speed than this within one window
const RISE_SHARE = 0.25; // share: a larger rise above the lowest coast-out speed or, without the signal, the lowest since a brake or let-go, starts a new movement
const RISE_PX = 3; // px: after the lift, a rise must also pass this, in two steps and from step to step, so whole-px rounding is never a rise
const HAND_CONFIRM = 0.9; // share: a first hand step after the lift starts a movement only when the step after it keeps this much of its size
const DROP_PX = 8; // px: a sudden drop counts when the coast-out would have moved at least this far
const DROP_SHARE = 0.3; // share: a sudden drop is a step of at most this share of that distance
const SETTLE_MS = 60; // ms: up to this long after the lift, no rise, drop or coast-out speed counts: the browser can merge and split these steps
const HOLD_MS = 50; // ms: a finger held still when its last step came longer than this before the lift
const NOTCH_PX = 4; // px: outside line mode, the smallest first step of a mouse's swipe
const NOTCH_MULTIPLES = [1, 2, 3]; // notches: how many one mouse event can join
const NOTCH_TIE = 1e-6; // notches: rounding error; as 32-bit numbers, 100 px at scale 1.5 is 66.66666412353516 and 300 px is 200

/** A step of the swipe; its speed is 0 when it was read over less than one window. */
interface IStep {
  t: number;
  dy: number;
  speed: number;
}

/** The time from one event to another. Unrounded, floating-point error could decide. */
function ms(from: number, to: number): number {
  return Math.round((to - from) * TIME_PARTS) / TIME_PARTS;
}

/** Gives every wheel event one reading. It needs all of them, in order. */
export class SwipeReader {
  /** The last event's distance in px, signed as its deltaY. */
  dy = 0;

  /** The last event's speed in px/ms; 0 for a new swipe and for an event without a step. */
  speed = 0;

  /**
   * The last event is a mouse notch: it is in line mode, or it equals the swipe's first
   * step, that step is at least 4 px, and every step so far is 1, 2 or 3 times that step.
   */
  notch = false;

  /** A lift has been read since the reader was made. */
  liftSignal = false;

  /** Read the next event; null when it carries nothing. */
  read(
    e: Pick<WheelEvent, 'timeStamp' | 'deltaY' | 'deltaX' | 'deltaMode'>
  ): SwipeReading | null {
    const t = e.timeStamp;
    const line = e.deltaMode === LINE_MODE;
    this.dy = line ? e.deltaY * LINE_PX : e.deltaY;
    this.speed = 0;
    this.notch = false;
    if (this.dy) {
      const reading = this._step(t, this.dy, line);
      this.notch = line || (this._notches && this.dy === this._first);
      return reading;
    }
    const last = this._steps[this._steps.length - 1];
    // One lift per swipe. With a deltaX, the event is a sideways step.
    if (!last || this._liftAt !== null || e.deltaX) {
      return null;
    }
    this._liftAt = t;
    // Unlike the page: a finger that held still before the lift has no coast-out, as
    // two recordings show, so the next step starts a new movement.
    this._held = ms(last.t, t) > HOLD_MS;
    // Unlike the page: the reader keeps the lift signal. No rule reads it after the
    // swipe's own lift, so every swipe uses the value from its start.
    this.liftSignal = true;
    return 'lift';
  }

  private _step(t: number, dy: number, line: boolean): SwipeReading {
    const last = this._steps[this._steps.length - 1];
    if (!last || this._held || dy * last.dy < 0) {
      return this._start(t, dy);
    }
    const size = Math.abs(dy);
    const lastSize = Math.abs(last.dy);
    const dt = Math.max(MIN_MS, ms(last.t, t));
    // A gap, a rise above the lowest coast-out speed or a sudden drop below the last one
    // starts a new movement. Until these speeds are known, _low and _coast let no rise
    // or drop happen.

    // Unlike the page: a stop of over 50 ms in the coast-out starts none, because the
    // step after it can be joined coast-out steps.
    // Unlike the page: for the same reason, a gap of up to 500 ms after the lift starts
    // none until a coast-out speed is known, or when the coast-out would have moved
    // DROP_PX or more in it.
    const far = this._coast * dt >= DROP_PX - TIE;
    const coasts = this._liftAt !== null && (far || !this._coast);
    // Unlike the page: a rise is read over two steps, and the second one must be larger.
    // With one step, a late or early timestamp can be a rise.
    const two = lastSize + size;
    const from2 = this._steps[this._steps.length - 2] ?? last;
    const twoMs = Math.max(MIN_MS, ms(from2.t, t));
    if (
      dt > (coasts ? COAST_GAP_MS : GESTURE_GAP_MS) ||
      (two > (1 + RISE_SHARE) * this._low * twoMs + RISE_PX + TIE &&
        size > lastSize + RISE_PX + TIE) ||
      (far && size <= DROP_SHARE * this._coast * dt + TIE)
    ) {
      return this._start(t, dy);
    }

    const step: IStep = { t, dy, speed: 0 };
    // shortcut: above 2540 steps per second the kept steps span less than one window,
    // so no new brake or let-go is read; raise MAX_STEPS if a device sends that many.
    this._steps.push(step);
    if (this._steps.length > MAX_STEPS) {
      this._steps.shift();
    }
    this._notches =
      this._notches &&
      NOTCH_MULTIPLES.some(n => Math.abs(dy / this._first - n) < NOTCH_TIE);

    // The speed is read from the last step that is at least one window old, or from
    // the first step. It is compared with that step's own speed.
    let from = this._steps.length - 2;
    while (from > 0 && ms(this._steps[from].t, t) < WINDOW_MS) {
      from--;
    }
    const span = ms(this._steps[from].t, t);
    let distance = 0;
    for (let i = from + 1; i < this._steps.length; i++) {
      distance += Math.abs(this._steps[i].dy);
    }
    const speed = distance / Math.max(MIN_MS, span);
    const earlier = this._steps[from].speed;
    step.speed = span >= WINDOW_MS ? speed : 0;
    this.speed = speed;

    if (this._liftAt !== null) {
      if (ms(this._liftAt, last.t) > SETTLE_MS) {
        this._coast = size / dt;
        this._low = Math.min(this._low, two / twoMs);
      }
      // Unlike the page: after the lift, the first hand step is a step clearly larger
      // than the one before it, when that step came over SETTLE_MS after the lift and
      // this one over SETTLE_MS after it. It starts a movement only when the step
      // after it, at most GESTURE_GAP_MS later, keeps HAND_CONFIRM of its size: a
      // joined coast-out step is followed by a much smaller one.
      // Unlike the page: a brake that is held at the lift stays a brake, and so does
      // its coast-out, until a new movement starts.
      if (this._hand !== null) {
        const confirmed =
          dt <= GESTURE_GAP_MS && size >= HAND_CONFIRM * this._hand + TIE;
        this._hand = null;
        if (confirmed) {
          return this._start(t, dy);
        }
      }
      if (
        ms(this._liftAt, last.t) > SETTLE_MS &&
        dt > SETTLE_MS &&
        size > lastSize + RISE_PX + TIE &&
        size > (1 + RISE_SHARE) * lastSize + TIE
      ) {
        this._hand = size;
      }
      return this._latch ?? 'let-go';
    }

    // Before the lift. With the signal, the finger is on the touchpad, so nothing reads
    // let-go and a rise returns a brake to the hand. Without it, the speed also tells
    // the let-go, and a rise after a brake or a let-go starts a new movement.
    const mouse = line || dy === this._first;
    let fell = false;
    if (this._latch) {
      const rise = this.liftSignal ? STEADY_BAND : RISE_SHARE;
      if (speed <= this._latchSpeed * (1 + rise) + TIE) {
        if (!this.liftSignal) {
          this._latchSpeed = Math.min(this._latchSpeed, speed);
        }
        return this._latch;
      }
      if (!this.liftSignal) {
        return this._start(t, dy);
      }
      this._latch = null;
    } else if (!mouse && speed < earlier) {
      if (speed <= (1 - BRAKE_LOSS) * earlier + TIE) {
        this._latch = 'brake';
        this._latchSpeed = speed;
        return this._latch;
      }
      fell = true;
      this._falls += 1;
      const fallMs = ms(this._pushAt, t);
      if (
        !this.liftSignal &&
        this._falls >= FALL_STEPS &&
        speed < (1 - STEADY_BAND) * this._push - TIE &&
        fallMs >= WINDOW_MS &&
        (fallMs >= SURE_FALL_MS || speed > (1 - EARLY_LOSS) * earlier + TIE)
      ) {
        this._latch = 'let-go';
        this._latchSpeed = speed;
        return this._latch;
      }
    }
    if (!fell) {
      this._falls = 0;
      this._push = speed;
    }
    if (speed >= (1 - PUSH_BAND) * this._push - TIE) {
      this._pushAt = t;
    }
    return mouse ? 'hand-mouse' : 'hand';
  }

  private _start(t: number, dy: number): SwipeReading {
    this._steps = [{ t, dy, speed: 0 }];
    this._first = dy;
    this._notches = Math.abs(dy) >= NOTCH_PX;
    this._liftAt = null;
    this._held = false;
    this._hand = null;
    this._latch = null;
    this._coast = 0;
    this._low = Infinity;
    this.speed = 0;
    return 'new-swipe';
  }

  private _steps: IStep[] = []; // the swipe's last steps; empty until a swipe starts
  private _first = 0; // the swipe's first step, in px
  private _notches = false; // the first step is a notch's size, and every step a multiple of it
  private _liftAt: number | null = null; // the time of the swipe's lift
  private _held = false; // the finger held still before that lift
  private _hand: number | null = null; // the first hand step's size, until the step after it confirms it
  private _latch: 'brake' | 'let-go' | null = null; // the reading that stays until a rise
  private _latchSpeed = 0; // the speed from which that rise is measured
  private _falls = 0; // falling steps in a row
  private _push = 0; // the speed of the last step that did not fall
  private _pushAt = 0; // the last time the speed was within PUSH_BAND of it
  private _coast = 0; // the speed of the last step, once it and the step before it came over SETTLE_MS after the lift; 0 until then
  private _low = Infinity; // the lowest speed of two such steps read together; Infinity until then
}
