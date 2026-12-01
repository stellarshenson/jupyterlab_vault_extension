/**
 * Unit tests for the swipe reader (src/vault/swipe). They replay the owner's recordings
 * (swipe-recordings.json), or copies with changes. The recordings hold no mouse. Those
 * events, and steps exactly at a limit, are made here.
 */

import { SwipeReader, SwipeReading } from '../vault/swipe';
import recordings from './swipe-recordings.json';

/** Events as the fixture holds them: [t in ms, deltaY, deltaMode, deltaX]. */
type Events = number[][];

/** The first set, trace-1 to trace-40, and the second, second-trace-1 to second-trace-56. */
const ALL: Events[] = recordings.traces.map(trace => trace.events);
const TRACES = ALL.slice(0, 40);
const SECOND = ALL.slice(40);

/** The events of trace-n, those of second-trace-n, and the finger's steps before the first lift of trace-n. */
const trace = (n: number): Events => TRACES[n - 1];
const second = (n: number): Events => SECOND[n - 1];
const finger = (n: number): Events =>
  trace(n).slice(
    0,
    trace(n).findIndex(e => !e[1])
  );

const noLifts = (events: Events): Events => events.filter(e => e[1] !== 0);

const later = (events: Events, ms: number): Events =>
  events.map(([t, ...rest]) => [t + ms, ...rest]);

/** Events from 'ms:px' pairs: the ms since the event before, and the deltaY. 0 px is a lift. */
function timed(pairs: string): Events {
  let t = 0;
  return pairs.split(' ').map(pair => {
    const [ms, deltaY] = pair.split(':').map(Number);
    t += ms;
    return [t, deltaY, 0, 0];
  });
}

/** Steps of these sizes, each `ms` after the one before. */
const every = (ms: number, sizes: number[], deltaMode = 0): Events =>
  sizes.map((size, n) => [n * ms, size, deltaMode, 0]);

function replay(
  events: Events,
  reader = new SwipeReader()
): (SwipeReading | null)[] {
  return events.map(([timeStamp, deltaY, deltaMode, deltaX]) =>
    reader.read({ timeStamp, deltaY, deltaMode, deltaX })
  );
}

/** What the reader exposes after each event. */
function exposed<K extends 'dy' | 'speed' | 'notch'>(
  key: K,
  events: Events,
  reader = new SwipeReader()
): SwipeReader[K][] {
  return events.map(event => {
    replay([event], reader);
    return reader[key];
  });
}

/** A reader that knows the lift signal, before its first swipe. */
function withSignal(): SwipeReader {
  return Object.assign(new SwipeReader(), { liftSignal: true });
}

/**
 * Readings in short: N new-swipe, H hand, M hand-mouse, B brake, G let-go, L lift and
 * - null. A number is the length of a run: 'N H6 L G28'.
 */
function runs(readings: (SwipeReading | null)[]): string {
  const letters = {
    'new-swipe': 'N',
    hand: 'H',
    'hand-mouse': 'M',
    brake: 'B',
    'let-go': 'G',
    lift: 'L'
  };
  return readings
    .map(reading => (reading ? letters[reading] : '-'))
    .join('')
    .replace(/(.)\1*/g, run => `${run[0]}${run.length > 1 ? run.length : ''} `)
    .trim();
}

/** The events that start a movement after the first one. */
const laterStarts = (readings: (SwipeReading | null)[]): number[] =>
  readings.map((_, i) => i).filter(i => i && readings[i] === 'new-swipe');

/**
 * The first steps of the movements inside the recordings. A smooth curve fitted to each
 * coast-out found them, without the reader's rules. The last steps of traces 6 and 31
 * are smaller than the curve, so they are probably first steps too. Trace-2 #48,
 * trace-7 #37 and trace-10 #36 are uncertain, and count as coast-out here.
 */
const TRUE_STARTS: Record<number, number[]> = {
  1: [42, 85, 129, 176],
  2: [49, 92, 137, 179, 236],
  4: [53],
  5: [41],
  6: [35],
  31: [50]
};

/**
 * Where the reader starts those movements. Only one is not where the accepted page
 * starts it. The page starts trace-1's second movement at #42, 99.7 ms after the step
 * before it, by its stopped-coast-out rule. The reader does not have that rule, so it
 * starts at #43. Both start trace-2's third movement at #93, and both read let-go at
 * trace-6 #35 and trace-31 #50.
 */
const STARTS: Record<number, number[]> = {
  1: [43, 85, 129, 176],
  2: [49, 93, 137, 179, 236],
  4: [53],
  5: [41]
};

/**
 * Traces that follow each other: a trace, the ms from its last event to the next
 * trace's first one, that trace, and so on. The ms come from the times at which the page
 * stored the traces, and each can be wrong by 2 ms and one frame.
 */
const JOINS = [
  [7, 17, 8, 32.8, 9, 33.6, 10, 16.9, 11],
  [14, 50.3, 15, 83.1, 16, 34.3, 17, 33, 18, 65.1, 19],
  [20, 17.9, 21, 33.2, 22, 16.6, 23, 32, 24, 33.5, 25, 66.1, 26, 68.1, 27],
  [33, 34.2, 34],
  [38, 99.7, 39, 84.6, 40]
];

describe('SwipeReader on the recordings', () => {
  it('lift rule: each movement has exactly one lift, its 0 event; only two one-step movements at the end of a recording have none', () => {
    expect(recordings.traces.map(({ id }) => id)).toEqual([
      ...TRACES.map((_, i) => `trace-${i + 1}`),
      ...SECOND.map((_, i) => `second-trace-${i + 1}`)
    ]);
    expect([TRACES.length, SECOND.length]).toEqual([40, 56]);
    const without: string[] = [];
    let lifts = 0;
    TRACES.forEach((events, i) => {
      const readings = replay(events);
      events.forEach((event, at) =>
        expect(readings[at] === 'lift').toBe(event[1] === 0)
      );
      const starts = [0, ...laterStarts(readings)];
      starts.forEach((start, n) => {
        const movement = readings.slice(start, starts[n + 1]);
        const own = movement.filter(reading => reading === 'lift').length;
        if (own === 0 && movement.length === 1) {
          without.push(`trace-${i + 1} #${start}`);
        } else {
          expect(own).toBe(1);
        }
        lifts += own;
      });
    });
    expect(lifts).toBe(49);
    expect(without).toEqual(['trace-5 #41', 'trace-17 #0']);
  });

  it('start rules: every recording and every movement inside it starts; without the stopped-coast-out rule, only trace-1 #42 changes, to #43', () => {
    const found: Record<number, number[]> = {};
    TRACES.forEach((events, i) => {
      const readings = replay(events);
      expect(readings[0]).toBe('new-swipe');
      const starts = laterStarts(readings);
      if (starts.length) {
        found[i + 1] = starts;
      }
      // Each is a true first step or the step after it.
      starts.forEach((start, n) =>
        expect([0, 1]).toContain(start - TRUE_STARTS[i + 1][n])
      );
    });
    expect(found).toEqual(STARTS);
  });

  it('start rules: back-to-back recordings start at their first step, at #1 for trace-9 and trace-15, and trace-16 and trace-40 start at #1 by the first hand step rule', () => {
    // The first hand step rule: after the lift, a step over the settle window after the
    // coast-out step before it, and clearly larger than it, is a first hand step; the
    // step after it, at most 160 ms later, starts the movement when it keeps 90 % of
    // its size. Rule D starts the movements it can; this rule closes trace-16 and
    // trace-40, whose first steps rule D does not see.
    const found = JOINS.map(group => {
      const reader = new SwipeReader();
      const starts: string[] = [];
      let from = 0;
      for (let k = 0; k < group.length; k += 2) {
        const n = group[k];
        replay(later(trace(n), from), reader).forEach((reading, at) => {
          if (reading === 'new-swipe') {
            starts.push(`${n}#${at}`);
          }
        });
        from += trace(n)[trace(n).length - 1][0] + group[k + 1];
      }
      return starts.join(' ');
    });
    expect(found).toEqual([
      '7#0 8#0 9#1 10#0 11#0',
      '14#0 15#1 16#1 17#0 18#0 19#0',
      '20#0 21#0 22#0 23#0 24#0 25#0 26#0 27#0',
      '33#0 34#0',
      '38#0 39#0 40#1'
    ]);
  });

  it('first hand step rule: the step after the first hand step starts the movement when it keeps 90 % of its size', () => {
    // The first hand step of trace-16 and trace-40, at the silences of the joins above:
    // each starts the movement on the step after it.
    const join = (
      a: number,
      gap: number,
      b: number
    ): (SwipeReading | null)[] => {
      const before = trace(a);
      return replay([
        ...before,
        ...later(trace(b), before[before.length - 1][0] + gap)
      ]).slice(before.length);
    };
    expect(join(15, 83.1, 16).indexOf('new-swipe')).toBe(1);
    expect(join(39, 84.6, 40).indexOf('new-swipe')).toBe(1);
    // A second step under 90 % of the first does not confirm it: trace-16's movement
    // is then read by rule D at #5, the first step of its own coast-out.
    const weak = trace(16).map((event, at) =>
      at === 1 ? [event[0], -108, event[2], event[3]] : event
    );
    const before = trace(15);
    const joined = replay([
      ...before,
      ...later(weak, before[before.length - 1][0] + 83.1)
    ]).slice(before.length);
    expect(joined[1]).toBe('let-go');
    expect(joined.indexOf('new-swipe')).toBe(5);
  });

  it('first hand step rule: the step must pass the one before it by 3 px and 25 %', () => {
    // -48 px is the step over SETTLE_MS after the lift; the candidate comes 70 ms after
    // it, both after the lift by over SETTLE_MS.
    const after = (candidate: string, next = '') =>
      replay(timed(`0:-100 16:0 70:-48 70:${candidate}${next}`)).slice(2);
    // 50 px: under +3 px, so it stays the coast-out.
    expect(after('-50')).toEqual(['let-go', 'let-go']);
    // 55 px: over +3 px, under +25 %, so it stays the coast-out.
    expect(after('-55')).toEqual(['let-go', 'let-go']);
    // 61 px: over both; the next step, within GESTURE_GAP_MS, starts the movement.
    expect(after('-61', ' 16:-60')).toEqual(['let-go', 'let-go', 'new-swipe']);
    // From an 8 px coast-out step, 10.5 px passes the 25 % share and fails +3 px, so
    // the +3 px conjunct alone keeps it a coast-out; 11.01 px passes both.
    const small = (candidate: string, next = '') =>
      replay(timed(`0:-100 16:0 70:-8 70:${candidate}${next}`)).slice(2);
    expect(small('-10.5', ' 16:-10')).toEqual(['let-go', 'let-go', 'let-go']);
    expect(small('-11.01', ' 16:-10')).toEqual([
      'let-go',
      'let-go',
      'new-swipe'
    ]);
  });

  it('coast-out rule: in the first set, which has no brake, every step between a lift and the next start reads let-go', () => {
    for (const events of TRACES) {
      let lifted = false;
      for (const reading of replay(events)) {
        expect(reading).not.toBe('brake');
        if (reading === 'new-swipe') {
          lifted = false;
        }
        if (lifted) {
          expect(reading).toBe('let-go');
        }
        lifted = lifted || reading === 'lift';
      }
    }
  });

  it('accepted readings: traces 6 to 40, 10 s apart, read as the page stored them', () => {
    // Every stored trace is new-swipe, this many hand, lift, and let-go to its end.
    // Trace-17 has one event. The page did not know the signal in trace-6 yet.
    const hands = [
      6, 6, 5, 6, 6, 7, 5, 4, 2, 4, 3, 0, 3, 5, 5, 5, 6, 5, 5, 3, 3, 5, 5, 4, 5,
      12, 9, 8, 8, 5, 5, 3, 5, 3, 7
    ];
    const reader = new SwipeReader();
    expect(hands).toHaveLength(35);
    hands.forEach((count, i) => {
      const events = trace(i + 6);
      const stored = [
        'new-swipe',
        ...Array(count).fill('hand'),
        'lift',
        ...Array(events.length).fill('let-go')
      ].slice(0, events.length);
      expect(replay(later(events, i * 10000), reader)).toEqual(stored);
    });
  });

  it('joined steps rule: 2 to 30 coast-out steps joined at any place after a lift start a movement only after more than 500 ms, or where named here', () => {
    // A coast-out ends at the next true first step. A start is false when the last lift
    // before it came after the last true first step.
    const to = (from: number, last: number): number[] =>
      Array.from({ length: last - from + 1 }, (_, i) => from + i);
    const ascending = (one: number, other: number): number => one - other;
    const wrong: Record<string, number[]> = {};
    let cases = 0;
    let long = 0;
    ALL.forEach((events, i) => {
      const { id } = recordings.traces[i];
      const starts = TRUE_STARTS[i + 1] ?? [];
      const lifts = events.map((_, at) => at).filter(at => !events[at][1]);
      for (const lift of lifts) {
        const end = starts.find(start => start > lift) ?? events.length;
        for (let at = lift + 1; at < end; at++) {
          const [t] = events[at - 1][1] ? events[at - 1] : events[at - 2];
          for (let count = 2; count <= 30 && at + count <= end; count++) {
            const steps = events.slice(at, at + count);
            const joined = [
              steps[count - 1][0],
              steps.reduce((sum, step) => sum + step[1], 0),
              0,
              0
            ];
            const readings = replay(
              [...events.slice(0, at), joined, ...events.slice(at + count)],
              withSignal()
            );
            cases += 1;
            const over = joined[0] - t > 500 + 1e-6;
            if (over) {
              long += 1;
              expect(readings[at]).toBe('new-swipe');
            }
            for (const start of laterStarts(readings)) {
              // In the recording's numbers, the joined event is its last step.
              const own = start < at ? start : start + count - 1;
              const last = (list: number[]): number =>
                Math.max(-1, ...list.filter(event => event <= own));
              if (last(lifts) > last(starts) && !(over && start === at)) {
                (wrong[`${id} #${own}`] ??= []).push(count);
              }
            }
          }
        }
      }
    });
    expect([cases, long]).toEqual([58084, 746]);
    Object.values(wrong).forEach(counts => counts.sort(ascending));
    // A recording and its event, and how many steps were joined. Only after the starts of
    // the last two groups do the events that read as the hand pull 48 px or more.
    expect(wrong).toEqual({
      // A gap of 160 to 500 ms at the end of a coast-out, which would have moved less
      // than 8 px. The cases with 12 steps or more, and second-trace-50 #54 with 6, are
      // drops of the joined event instead.
      'second-trace-46 #79': [8],
      'second-trace-46 #80': [9],
      'second-trace-46 #81': [10],
      'second-trace-46 #83': [6],
      'second-trace-46 #84': [5, 7],
      'second-trace-46 #85': [4, 5, 6, 16],
      'second-trace-46 #86': [3, 4, 5],
      'second-trace-46 #87': [2, 3],
      'second-trace-50 #52': [5],
      'second-trace-50 #53': [4, 6],
      'second-trace-50 #54': [2, 3, 6],
      'second-trace-54 #74': [4, 18, 19, 20],
      'second-trace-56 #62': [7],
      'second-trace-56 #63': [8],
      'second-trace-56 #64': [4, 5, 12],
      'second-trace-56 #65': [2, 3, 4, 13],
      // A drop: the recording's last step, which is small, after the joined event.
      'second-trace-2 #49': to(20, 29),
      'second-trace-5 #55': to(9, 29),
      'second-trace-13 #44': to(3, 30),
      'second-trace-42 #39': to(13, 29),
      'second-trace-43 #49': to(26, 29),
      // A drop: the joined event itself, because the coast-out slowed down in the pause.
      'second-trace-54 #73': [17, 19],
      'second-trace-55 #47': [12],
      // The same with 25 steps or more, in a pause of over 400 ms.
      'second-trace-2 #41': [27],
      'second-trace-2 #42': [28],
      'second-trace-2 #43': [29],
      'second-trace-8 #37': [25],
      'second-trace-8 #38': [26],
      'second-trace-8 #39': [27],
      'second-trace-8 #40': [28],
      'second-trace-8 #41': [29],
      'second-trace-10 #40': [27],
      'second-trace-10 #41': [28],
      'second-trace-10 #42': [29],
      'trace-1 #168': [27],
      'trace-1 #169': [28],
      'trace-1 #170': [29],
      'trace-1 #171': [30],
      'trace-31 #46': [29],
      // A drop: after a joined event that ends at #83 or #84, the first step of the
      // coast-out of the movement that starts at #85 is small enough. The first hand
      // step rule now starts the joins of 11 and 12 earlier, so only 13 to 30 remain.
      'trace-1 #91': to(13, 30)
    });
  }, 60000);

  it('time rule: absolute times give the same readings and speeds as times from 0', () => {
    for (const events of ALL) {
      const moved = later(events, 81234.7);
      expect(replay(moved)).toEqual(replay(events));
      expect(exposed('speed', moved)).toEqual(exposed('speed', events));
    }
    // A rise exactly at its limit, 13.9 hours after the page was opened.
    const tie = timed('0:10 10:11 5:0 61:66 20:20 20.8:34');
    expect(runs(replay(later(tie, 50000000.1)))).toBe('N H L G3');
  });

  it('speed rule: the distance since the last step at least 50 ms old, or the first step, over the time since it; 0 at a start and without a step', () => {
    for (const events of ALL) {
      const speeds = exposed('speed', events);
      let steps: Events = [];
      replay(events).forEach((reading, i) => {
        const [t, deltaY] = events[i];
        if (reading === 'new-swipe') {
          steps = [];
        }
        let speed = 0;
        if (deltaY && steps.length) {
          const old = steps.filter(step => t - step[0] > 50 - 1e-6);
          const from = old.length ? old.length - 1 : 0;
          const sum = [...steps.slice(from + 1), events[i]].reduce(
            (px, step) => px + Math.abs(step[1]),
            0
          );
          speed = sum / Math.max(1, t - steps[from][0]);
        }
        if (deltaY) {
          steps.push(events[i]);
        }
        expect(speeds[i]).toBeCloseTo(speed, 9);
      });
    }
  });
});

describe('SwipeReader on the second set of recordings', () => {
  /** Events that go on `ms` after the last one of those before them. */
  const then = (before: Events, ms: number, events: Events): Events => [
    ...before,
    ...later(events, before[before.length - 1][0] + ms - events[0][0])
  ];
  /** Their readings, with the signal, as the owner's page read all but the first trace. */
  const after = (before: Events, ms: number, events: Events) =>
    replay(then(before, ms, events), withSignal()).slice(before.length);
  /** The recordings with at least 3 finger steps before their first lift, with a positive (1) or negative (-1) first deltaY. */
  const movements = (direction: number): Events[] =>
    ALL.filter(events => events.findIndex(e => !e[1]) >= 3).map(events => {
      const sign = direction * Math.sign(events[0][1]);
      return events.map(([t, deltaY, ...rest]) => [t, sign * deltaY, ...rest]);
    });

  it('accepted readings: the traces, 10 s apart, read as the page stored them; only the coast-outs of the braked lifts change', () => {
    // A trace that is not listed is new-swipe, hand up to its lift, and let-go to its end.
    const others: Record<number, string> = {
      3: 'N H5 M L G39',
      12: 'N',
      18: 'N M H17 L G58',
      31: 'N H13',
      36: 'N M14 H M H M2',
      37: 'N L',
      38: 'N',
      47: 'N',
      48: 'N M2 H M2 H4 M3 H M6 H M4 L',
      49: 'N H10 B16 L',
      51: 'N H M H2 M8',
      55: 'N H24 M2 H M L G18',
      // The page stored let-go after these lifts. A brake held at the lift stays a brake.
      35: 'N H7 B8 H6 B3 H5 B7 L B',
      53: 'N H6 B L B32',
      54: 'N H6 B35 H7 B L B24'
    };
    const reader = new SwipeReader();
    SECOND.forEach((events, i) => {
      const lift = events.findIndex(e => !e[1]);
      expect(runs(replay(later(events, i * 10000), reader))).toBe(
        others[i + 1] ?? `N H${lift - 1} L G${events.length - lift - 1}`
      );
    });
  });

  it.each([35, 53, 54])(
    'held brake rule: the coast-out of second-trace-%i stays a brake to its end, and the next movement starts',
    n => {
      const braked = replay(second(n), withSignal());
      const lift = braked.indexOf('lift');
      expect(braked[lift - 1]).toBe('brake');
      expect(new Set(braked.slice(lift + 1))).toEqual(new Set(['brake']));
      for (const [ms, direction] of [
        [501, -1],
        [20, 1]
      ]) {
        const [next] = movements(direction);
        expect(after(second(n), ms, next)).toEqual(replay(next, withSignal()));
      }
    }
  );

  it.each([48, 49])(
    'hold rule: after the hold and the lift of second-trace-%i, which has no coast-out, every movement reads as it does alone',
    n => {
      for (const next of [...movements(1), ...movements(-1)]) {
        const alone = replay(next, withSignal());
        for (const ms of [5, 50, 100, 400]) {
          expect(after(second(n), ms, next)).toEqual(alone);
        }
      }
    }
  );

  it('gap rule: after second-trace-37, a lift with no hold and no coast-out, a movement the same way after 100, 200 or 400 ms is read 2 or more events late', () => {
    const [[step], [lift]] = second(37);
    expect([second(37).length, lift - step]).toEqual([2, 8]);
    /** How many movements start at each of their events, and how many not before their lift. */
    const starts = (ms: number, direction: number): Record<string, number> => {
      const found: Record<string, number> = {};
      for (const next of movements(direction)) {
        const at = after(second(37), ms, next).indexOf('new-swipe');
        const own = next.findIndex(e => !e[1]);
        const when = at < 0 ? 'never' : at > own ? 'after its lift' : at;
        found[when] = (found[when] ?? 0) + 1;
      }
      return found;
    };
    // The coast-out speeds are known after two steps, so event 2 is the first that can
    // start it, about 33 ms late. LIMIT: 15 of 88 movements do not start before their
    // own lift, because none of their finger steps starts one. In 13 of them, the first
    // step after that lift does, so the coast-out reads as the hand.
    for (const ms of [100, 200, 400]) {
      expect(starts(ms, -1)).toEqual({
        2: 53,
        3: 14,
        4: 2,
        5: 2,
        12: 1,
        24: 1,
        'after its lift': 13,
        never: 2
      });
      expect(starts(ms, 1)).toEqual({ 0: 88 });
    }
    // 500 ms after the last step, and 0.1 ms later.
    expect(starts(492, -1)).not.toHaveProperty('0');
    expect(starts(492.1, -1)).toEqual({ 0: 88 });
  });

  it('rise rule: second-trace-31 goes on with the coast-out of second-trace-30 after 13.6 ms, the silence by the frame times', () => {
    const silence = (ms: number): string =>
      runs(after(second(30), ms, second(31)));
    expect(silence(13.6)).toBe('G14');
    for (let tenths = 50; tenths <= 240; tenths++) {
      expect(silence(tenths / 10)).toBe('G14');
    }
    // LIMIT: after a longer silence, the first pair of steps sets a lower speed, and the
    // 124 px of two frames are a rise. The save clock gives about 29 ms.
    expect(silence(24.1)).toBe('G2 N H11');
    expect(silence(29)).toBe('G2 N H11');
  });

  it('rise and drop rules: with every time moved by up to 2 ms, 100 times for each of 84 coast-outs, 66 false starts, all sudden drops at the last step of three recordings', () => {
    let seed = 1;
    /** The next number from 0 to 1 (mulberry32), always the same for this seed. */
    const random = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let x = Math.imul(seed ^ (seed >>> 15), seed | 1);
      x ^= x + Math.imul(x ^ (x >>> 7), x | 61);
      return ((x ^ (x >>> 14)) >>> 0) / 2 ** 32;
    };
    const found: Record<string, number> = {};
    const lifted = recordings.traces
      .slice(5)
      .filter(({ events }) => events.some(e => !e[1]));
    expect(lifted).toHaveLength(84);
    for (let copy = 0; copy < 100; copy++) {
      for (const { id, events } of lifted) {
        let last = -1;
        const moved = events.map(([t, ...rest]) => {
          last = Math.max(last + 0.1, t + (random() * 2 - 1) * 2);
          return [last, ...rest];
        });
        const readings = replay(moved, withSignal());
        const lift = readings.indexOf('lift');
        for (const at of laterStarts(readings).filter(start => start > lift)) {
          const [[t0], [t1, before], [t2, size]] = moved.slice(at - 2);
          expect(size / ((before / (t1 - t0)) * (t2 - t1))).toBeLessThan(0.3);
          expect(at).toBe(events.length - 1);
          found[`${id} #${at}`] = (found[`${id} #${at}`] ?? 0) + 1;
        }
      }
    }
    expect(found).toEqual({
      'second-trace-5 #55': 25,
      'second-trace-13 #44': 35,
      'second-trace-42 #39': 6
    });
  });
});

describe('SwipeReader at the lift', () => {
  it('lift rule: a 0 event is a lift only after a step, once per swipe, and not with a sideways delta', () => {
    const steps = finger(12);
    const t = steps[steps.length - 1][0];
    const sideways = [t + 5, 0, 0, -3];
    const zero = [t + 10, 0, 0, 0];
    const reader = new SwipeReader();
    expect(runs(replay([[-5, 0, 0, 0], sideways], reader))).toBe('-2');
    expect(runs(replay([...steps, sideways], reader))).toBe('N H5 -');
    expect(reader.liftSignal).toBe(false);
    // A step with a sideways delta is still a step.
    expect(runs(replay([[t + 6, -90, 0, 95]], reader))).toBe('H');
    expect(runs(replay([zero, zero, sideways], reader))).toBe('L -2');
    expect(reader.liftSignal).toBe(true);
    expect([reader.dy, reader.speed, reader.notch]).toEqual([0, 0, false]);
    expect(runs(replay(later(trace(12).slice(7, 9), 5), reader))).toBe('G2');
    // One step is enough, and the lift can come over 160 ms after it.
    expect(runs(replay(timed('0:30 8:0 20:28'), withSignal()))).toBe('N L G');
    expect(runs(replay(timed('0:10 10:11 200:0')))).toBe('N H L');
  });

  it('signal rule: it appears at the first lift, stays across swipes, and that swipe is still read without it', () => {
    const steps = noLifts(trace(12));
    const zero = [steps[steps.length - 1][0] + 10, 0, 0, 0];
    const reader = new SwipeReader();
    // Without the signal, the speed tells the coast-out.
    expect(runs(replay(steps, reader))).toBe('N H12 G17');
    expect(reader.liftSignal).toBe(false);
    // The first lift comes last here, so every step before it is read without the signal.
    expect(runs(replay(later([...steps, zero], 2000), reader))).toBe(
      'N H12 G17 L'
    );
    expect(reader.liftSignal).toBe(true);
    // The next swipes have the signal.
    expect(runs(replay(later(steps, 4000), reader))).toBe('N H29');
    expect(runs(replay(later(steps, 6000), reader))).toBe('N H29');
    expect(reader.liftSignal).toBe(true);
  });

  it('hold rule: after more than 50 ms without a finger step before the lift, the next step starts a new movement at once', () => {
    const steps = finger(12);
    const held = (wait: number): string => {
      const lift = steps[steps.length - 1][0] + wait;
      return runs(
        replay([
          ...steps,
          // A sideways event is not a step.
          [lift - 1, 0, 0, 3],
          [lift, 0, 0, 0],
          ...later(finger(13).slice(1, 4), lift - 10)
        ])
      );
    };
    expect(held(50)).toBe('N H5 - L G3');
    expect(held(50.001)).toBe('N H5 - L N H2');
    // With the signal, at 90 ms after the lift, after a longer hold and after one step.
    const after = (pairs: string): string =>
      runs(replay(timed(pairs), withSignal()));
    expect(after('0:10 10:11 50.1:0 90:12')).toBe('N H L N');
    expect(after('0:10 10:11 120:0 20:12')).toBe('N H L N');
    // A slow drag too.
    expect(after('0:1 10:1 60:0 20:1')).toBe('N M L N');
    expect(after('0:10 60:0 20:12')).toBe('N L N');
    // Floating-point arithmetic makes 64.4 - 14.4 more than 50.
    expect(after('0:10 14.4:11 50:0 20:12')).toBe('N H L G');
    // A held brake or let-go does not stop it, and that lift is the signal too.
    expect(after('0:30 50:100 50:50 60:0 20:40')).toBe('N H B L N');
    const reader = new SwipeReader();
    const letGo = timed('0:30 50:100 50:75 50:65 60:0 20:40');
    expect(runs(replay(letGo, reader))).toBe('N H2 G L N');
    expect(reader.liftSignal).toBe(true);
  });

  it('settle rule: no step up to 60 ms after the lift, and neither of the first two after that, is a rise, a drop or a gap of up to 500 ms', () => {
    // After trace-1's lift at #48 come 1, 84 and 153 px. Only the last step is more than
    // 60 ms after it.
    expect(runs(replay(trace(1)).slice(48, 52))).toBe('L G3');
    // Trace-18 goes from 1 px to 199 px within 33 ms of the lift.
    expect(runs(replay(trace(18)).slice(4, 7))).toBe('L G2');
    // The coast-out speeds are known after two steps that came over 60 ms after the
    // lift, so the third one can start a movement.
    const after = (pairs: string): string =>
      runs(replay(timed(`0:10 10:11 5:0 ${pairs}`)));
    expect(after('60:1 20:1 20:20')).toBe('N H L G3');
    expect(after('60.001:1 20:1 20:20')).toBe('N H L G2 N');
    // Floating-point arithmetic makes 64.4 - 4.4 more than 60.
    expect(runs(replay(timed('0:10 4:11 0.4:0 60:2 20:2 20:60')))).toBe(
      'N H L G3'
    );
    // Against the first one's speed, the second would be a rise, a drop, or a step after
    // a gap of over 160 ms in which the coast-out moves less than 8 px. It is none.
    expect(after('61:66 20:500')).toBe('N H L G2');
    expect(after('61:66 20:1')).toBe('N H L G2');
    expect(after('61:1 500:1')).toBe('N H L G2');
    expect(after('61:1 500.001:1')).toBe('N H L G N');
  });

  it('gap rule: a step over 160 ms after the last step starts a new swipe; after a lift without a hold, over 500 ms until a coast-out speed is known', () => {
    const [first, second] = finger(3);
    const gap = (ms: number): string =>
      // A sideways event in between is not a step.
      runs(replay([first, [80, 0, 0, 3], [ms, ...second.slice(1)]]));
    expect(gap(160)).toBe('N - H');
    // Times are rounded to 0.001 ms.
    expect(gap(160.0004)).toBe('N - H');
    expect(gap(160.0006)).toBe('N - N');
    // With the signal too, and in a brake with or without it.
    expect(runs(replay(timed('0:10 10:11 161:12'), withSignal()))).toBe(
      'N H N'
    );
    const braked = timed('0:30 50:100 50:50 161:50');
    expect(runs(replay(braked))).toBe('N H B N');
    expect(runs(replay(braked, withSignal()))).toBe('N H B N');
    const lifted = trace(6).slice(0, 8);
    const [t] = lifted[6];
    expect(runs(replay([...lifted, [t + 500, 89, 0, 0]]))).toBe('N H6 L G');
    expect(runs(replay([...lifted, [t + 500.1, 89, 0, 0]]))).toBe('N H6 L N');
  });

  it('direction rule: a step the other way starts a new swipe, also in a brake, in a let-go and within 60 ms of the lift', () => {
    // Trace-17 is one step down; trace-18 goes up 33 ms later.
    expect(
      runs(replay([...trace(17), ...later(trace(18).slice(0, 4), 33)]))
    ).toBe('N2 H3');
    expect(
      runs(
        replay([...trace(6).slice(0, 8), ...later(trace(12).slice(0, 2), 110)])
      )
    ).toBe('N H6 L N H');
    const turned = timed('0:30 50:100 50:50 50:-20');
    expect(runs(replay(turned, withSignal()))).toBe('N H B N');
    expect(runs(replay(turned))).toBe('N H B N');
    expect(runs(replay(timed('0:30 50:100 50:75 50:65 50:-1')))).toBe(
      'N H2 G N'
    );
  });
});

describe('SwipeReader in the coast-out', () => {
  // A lift, then 66 px in 66 ms and 20 px in 20 ms: the last and the lowest coast-out
  // speed are 1 px/ms.
  const COASTING = '61:66 20:20';
  const COAST = `0:10 10:11 5:0 ${COASTING}`;
  const coast = (pairs: string): string =>
    runs(replay(timed(`${COAST} ${pairs}`)).slice(5));

  it('rise rule: a step starts a new movement when it and the one before it are over 1.25 x the lowest such speed + 3 px, and it is over 3 px larger than the one before', () => {
    // Trace-2 goes from 14 to 49 px, and trace-1 from 7 to 99 px after 100 ms.
    expect(runs(replay(trace(2)).slice(47, 50))).toBe('G2 N');
    expect(runs(replay(trace(1)).slice(84, 86))).toBe('G N');
    // The limit for both steps is 53 px in 20 + 20 ms, and 78 px in 20 + 40 ms.
    expect(coast('20:33')).toBe('G');
    expect(coast('20:33.01')).toBe('N');
    expect(coast('40:58')).toBe('G');
    expect(coast('40:58.01')).toBe('N');
    // In 20 + 5 ms the two steps can pass their limit of 34.25 px with 14.26 px, but the
    // step must also be over 23 px.
    expect(coast('5:23')).toBe('G');
    expect(coast('5:23.01')).toBe('N');
    // The lowest speed counts, not the last: 1, then 0.9 px/ms after 16 px.
    expect(coast('20:24 20:29')).toBe('G2');
    expect(coast('20:24 20:29.01')).toBe('G N');
    expect(coast('20:16 20:22 20:26')).toBe('G3');
    expect(coast('20:16 20:22 20:26.01')).toBe('G2 N');
  });

  it('drop rule: a step of at most 30 % of the 8 px or more that the last coast-out speed gives starts a new movement', () => {
    // 2 px where the coast-out would move about 35 px, and 1 px where it would move 28.
    expect(runs(replay(trace(2)).slice(136, 138))).toBe('G N');
    expect(runs(replay(trace(2)).slice(178, 180))).toBe('G N');
    expect(coast('20:6')).toBe('N');
    expect(coast('20:6.01')).toBe('G');
    expect(coast('8:2')).toBe('N');
    expect(coast('7.99:2')).toBe('G');
    // The last speed counts, not the lowest, for the 30 % and for the 8 px.
    expect(coast('20:28 20:8.4')).toBe('G N');
    expect(coast('20:28 20:8.41')).toBe('G2');
    expect(coast('4:7 5:2')).toBe('G N');
  });

  it('lift rule: a second 0 event in the coast-out changes nothing', () => {
    expect(coast('60:0 20:66')).toBe('- G');
    expect(coast('5:0 20:12 20:31.01')).toBe('- G N');
  });

  it('stop rule of the page: not in the reader, so a coast-out goes on after a stop of up to 500 ms in which it would have moved 8 px or more', () => {
    expect(coast('50.1:30 160:80')).toBe('G2');
    expect(coast('500:151')).toBe('G');
  });

  it('gap rule in the coast-out: over 500 ms always starts a swipe; over 160 ms only with a rise, a drop, or less than 8 px from the coast-out', () => {
    expect(coast('500.001:151')).toBe('N');
    expect(coast('200:258')).toBe('G');
    expect(coast('200:258.01')).toBe('N');
    expect(coast('200:60')).toBe('N');
    expect(coast('200:60.01')).toBe('G');
    // 5 px, then 4.9 px, in 100 ms: at 161 ms the coast-out would have moved 8.05 or 7.889 px.
    const slow = (px: number, ms = 161): string =>
      runs(replay(timed(`0:10 10:11 5:0 95:5 100:${px} ${ms}:5`)).slice(-1));
    expect(slow(5)).toBe('G');
    expect(slow(4.9)).toBe('N');
    expect(slow(4.9, 160)).toBe('G');
  });

  it('time rule: less than 1 ms counts as 1 ms', () => {
    expect(exposed('speed', timed('0:10 0.5:7 1.5:3'))).toEqual([0, 7, 5]);
    // Two steps within 1 ms: the limit for both is 1.25 x 1 + 3 px.
    expect(coast('0.3:0.3 0.3:3.95')).toBe('G2');
    expect(coast('0.3:0.3 0.3:3.96')).toBe('G N');
    // Without the minimum, 3 px in 0 ms would give an infinite speed, then a drop.
    expect(coast('0:3 20:24')).toBe('G2');
  });

  it('start and settle rules: they also apply in the coast-out of a brake or a let-go held at the lift', () => {
    const brake = '0:30 50:100 50:50 5:0';
    const letGo = '0:30 50:100 50:75 50:65 5:0';
    const last = (pairs: string): string => {
      const events = timed(pairs);
      const readings = replay(events);
      // The other way, every reading is the same.
      expect(replay(events.map(([t, deltaY]) => [t, -deltaY, 0, 0]))).toEqual(
        readings
      );
      return runs(readings.slice(-2));
    };
    for (const [held, letter] of [
      [brake, 'B'],
      [letGo, 'G']
    ]) {
      // A stop of up to 500 ms starts nothing, before and after the speed is known.
      expect(last(`${held} 61:66 495:300`)).toBe(`${letter}2`);
      expect(last(`${held} ${COASTING} 500:300`)).toBe(`${letter}2`);
      // A drop, a rise, a gap and the other direction.
      for (const next of ['20:6', '20:60', '501:300', '20:-18']) {
        expect(last(`${held} ${COASTING} ${next}`)).toBe(`${letter} N`);
      }
      // No rise counts within 60 ms of the lift.
      expect(last(`${held} 20:5 20:60`)).toBe(`${letter}2`);
    }
  });

  it('start rules: a new movement forgets the coast-out before it', () => {
    // The last and lowest speed are 1 px/ms, then 10 or 0.1 px/ms in the new movement.
    const next = (px: number): string => coast(`20:-10 10:-11 5:0 61:${-px}`);
    expect(next(660)).toBe('N H L G');
    expect(next(6.6)).toBe('N H L G');
  });
});

describe('SwipeReader before the lift', () => {
  /** Steps 50 ms apart, so each step's speed is its own px / 50. */
  const slow = (sizes: number[], reader?: SwipeReader): string =>
    runs(replay(every(50, sizes), reader));

  it('brake rule: losing half of the speed of one 50 ms window earlier is a brake', () => {
    expect(slow([30, 100, 50])).toBe('N H B');
    expect(slow([30, 100, 50.000001])).toBe('N H2');
    expect(slow([30, 100, 50], withSignal())).toBe('N H B');
    // A speed read over less than one window is not compared.
    expect(runs(replay(timed('0:30 49.999:100 50:1')))).toBe('N H2');
    expect(runs(replay(timed('0:30 50:100 49.999:1')))).toBe('N H2');
  });

  it('brake rule: with the signal, a rise of over 20 % above the speed where it began returns it to the hand', () => {
    expect(slow([30, 100, 50, 25, 60], withSignal())).toBe('N H B3');
    expect(slow([30, 100, 50, 25, 60.01], withSignal())).toBe('N H B2 H');
    // Returned to the hand, the swipe can brake again and lift without a brake.
    expect(slow([30, 100, 50, 61, 30.5], withSignal())).toBe('N H B H B');
    // A step of 1 px can be that rise.
    expect(runs(replay(timed('0:65 61:50 61:1 50:1'), withSignal()))).toBe(
      'N H B H'
    );
    const steps = timed('0:30 50:100 50:50 50:61 9:0');
    expect(runs(replay([...steps, [230, 40, 0, 0]], withSignal()))).toBe(
      'N H B H L G'
    );
  });

  it('brake and let-go rule: without the signal, a rise of over 25 % above the lowest speed since then is a new swipe with no speed', () => {
    expect(slow([30, 100, 50, 25, 31.25])).toBe('N H B3');
    expect(slow([30, 100, 50, 25, 31.26])).toBe('N H B2 N');
    expect(slow([30, 100, 50, 25, 30, 31.26])).toBe('N H B3 N');
    expect(slow([30, 100, 75, 65, 60, 75])).toBe('N H2 G3');
    expect(slow([30, 100, 75, 65, 60, 75.01])).toBe('N H2 G2 N');
    expect(exposed('speed', every(50, [30, 100, 50, 80]))).toEqual([
      0, 2, 1, 0
    ]);
  });

  it.each([
    ['without the signal', new SwipeReader()],
    ['with the signal', withSignal()]
  ])(
    'held brake rule, %s: a brake held at the lift stays a brake with its coast-out, until a new movement',
    (_, reader) => {
      // The finger's steps of trace-3, a brake, then its own lift and coast-out.
      const steps = finger(3);
      const [t] = steps[steps.length - 1];
      const brake = later(every(16.7, [12, 6, 4, 3]), t + 16.7);
      const coastOut = later(trace(3).slice(steps.length), 70);
      const end = coastOut[coastOut.length - 1][0];
      expect(runs(replay([...steps, ...brake, ...coastOut], reader))).toBe(
        'N H17 B3 L B52'
      );
      // Trace-6 is the new movement. Nothing braked before its lift, so it lets go.
      expect(runs(replay(later(trace(6).slice(0, 10), end + 10), reader))).toBe(
        'N H6 L G2'
      );
    }
  );

  it('signal rule: with it a slow fall before the lift reads hand, without it let-go', () => {
    expect(slow([30, 100, 90, 80, 70, 60])).toBe('N H3 G2');
    expect(slow([30, 100, 90, 80, 70, 60], withSignal())).toBe('N H5');
  });

  it('let-go rule: it needs two falling steps in a row', () => {
    expect(slow([30, 100, 75])).toBe('N H2');
    expect(slow([30, 100, 75, 65])).toBe('N H2 G');
    // A rise, or an equal speed, is not a fall.
    expect(slow([30, 100, 75, 76, 60])).toBe('N H4');
    expect(slow([30, 100, 100, 79])).toBe('N H3');
  });

  it('let-go rule: it needs a speed over 20 % below the push speed, the speed of the last step that did not fall', () => {
    expect(slow([30, 100, 85, 80])).toBe('N H3');
    expect(slow([30, 100, 85, 79.99])).toBe('N H2 G');
    expect(slow([30, 100, 110, 100, 88])).toBe('N H4');
    expect(slow([30, 100, 110, 100, 87.99])).toBe('N H3 G');
  });

  // Steps 25 ms apart. The push, 2 px/ms, ends at 75 ms with the fourth step.
  const PUSH = '0:20 25:50 25:50 25:50';
  const fall = (pairs: string): string =>
    runs(replay(timed(`${PUSH} ${pairs}`)).slice(4));

  it('let-go rule: it needs a fall of at least 50 ms', () => {
    expect(fall('25:30 25:45')).toBe('H G');
    expect(fall('25:30 24.999:35')).toBe('H2');
  });

  it('let-go rule: up to 100 ms into the fall, it needs a loss of less than 30 % within one window', () => {
    expect(fall('25:30 25:40')).toBe('H2');
    expect(fall('25:30 25:40.01')).toBe('H G');
    expect(fall('25:30 25:35 25:15 24.999:25')).toBe('H4');
    expect(fall('25:30 25:35 25:15 25:25')).toBe('H3 G');
  });

  it('let-go rule: the fall starts at the last step at most 10 % below the push speed', () => {
    expect(slow([30, 100, 90, 62.5])).toBe('N H3');
    expect(slow([30, 100, 89.99, 62.5])).toBe('N H2 G');
  });

  it('mouse rule: a step equal to the first one, or in line mode, is neither a brake nor a fall, and alone does not end a brake', () => {
    expect(slow([50, 100, 50])).toBe('N H M');
    expect(slow([50, 100, 45, 50])).toBe('N H B2');
    // A rise to the first step's size does end it.
    expect(slow([65, 100, 45, 65], withSignal())).toBe('N H B M');
    expect(slow([65, 100, 75, 65, 60])).toBe('N H2 M H');
    expect(runs(replay(every(50, [5, 10, 2, 1], 1)))).toBe('N M3');
  });

  it.each([
    // Each limit is met exactly, but floating-point arithmetic passes it.
    ['rise, two steps', '0:10 10:11 5:0 61:66 9:19 27:35', 'G'],
    ['rise, 3 px', '0:10 10:11 5:0 61:0.2 20:0.47 20:3.47', 'G'],
    ['drop, 8 px', '0:10 10:11 5:0 61:66 98:8 98:2', 'N'],
    ['drop, 30 %', '0:10 10:11 5:0 61:66 15:5 30:3', 'N'],
    ['25 % rise', '0:30 50:100 50:36 50:45', 'B'],
    ['brake', '0:0.4 25:0.3 25:0.3 25:0.1 25:0.2', 'B'],
    ['20 % below the push', '0:3 50:10 50:9 50:8', 'H'],
    ['30 % loss', '0:3 50:11 50:10 50:7', 'H'],
    ['10 % below the push', '0:3 50:10 50:9 50:6', 'H']
  ])(
    'tie rule: floating-point error does not decide a tie (%s)',
    (_, pairs, last) => {
      expect(runs(replay(timed(pairs)).slice(-1))).toBe(last);
    }
  );

  it('tie rule: floating-point error does not decide a tie (20 % rise, with the signal)', () => {
    expect(slow([30, 150, 75, 90], withSignal())).toBe('N H B2');
  });
});

describe('SwipeReader without the lift signal', () => {
  // The readings of trace-1 to trace-40 without their 0 events.
  const FALLBACK = [
    'N H11 G30 N H15 G25 N M H12 G30 N H5 B N H9 G28 N H5 B N H11 G19',
    'N H10 G37 N H14 G28 N H11 G32 N H10 G30 N H5 B50 N H16 G15',
    'N H16 B35 N H2 M H10 G3',
    'N H7 G45 N H10 B41',
    'N H11 G28 N',
    'N H16 G18',
    'N H10 B26',
    'N H6 B27',
    'N H7 B26',
    'N H7 B28',
    'N H8 B116',
    'N H12 G17',
    'N H4 B24',
    'N H6 B26',
    'N H11 G22',
    'N H12 G20',
    'N',
    'N H13 G35',
    'N H8 G22',
    'N H6 B23',
    'N H6 B23',
    'N H6 B21',
    'N H5 B23',
    'N H6 B63',
    'N H12 G19',
    'N H7 G34',
    'N H5 B N H9 G16',
    'N H7 G28',
    'N H9 G36',
    'N H7 G59',
    'N H14 G35',
    'N H17 G25',
    'N H10 G36',
    'N H15 G38',
    'N H7',
    'N H13 G28',
    'N H10 G30',
    'N H15 G29',
    'N H11 G40',
    'N H9 B49 N H2 M H5'
  ];

  it('fallback rules: the recordings without their 0 events keep their readings', () => {
    const reader = new SwipeReader();
    const found = TRACES.map((events, i) =>
      runs(replay(later(noLifts(events), i * 10000), reader))
    );
    expect(found).toEqual(FALLBACK);
    expect(reader.liftSignal).toBe(false);
  });

  it('fallback rules: the movements inside the recordings start at their first step or the next one; five other steps also read as a start', () => {
    const others: string[] = [];
    let movements = 0;
    TRACES.forEach((events, i) => {
      const kept = events.map((_, at) => at).filter(at => events[at][1]);
      const starts = laterStarts(replay(noLifts(events))).map(at => kept[at]);
      // Traces 6 and 31 end at their first step, which reads as coast-out.
      const real = (STARTS[i + 1] && TRUE_STARTS[i + 1]) ?? [];
      for (const first of real) {
        expect(
          starts.filter(start => start === first || start === first + 1)
        ).toHaveLength(1);
      }
      movements += real.length;
      others.push(
        ...starts
          .filter(at => !real.includes(at) && !real.includes(at - 1))
          .map(at => `trace-${i + 1} #${at}`)
      );
    });
    expect(movements).toBe(11);
    expect(others).toEqual([
      'trace-1 #138',
      'trace-1 #184',
      'trace-3 #53',
      'trace-27 #8',
      'trace-40 #60'
    ]);
  });

  // The three fallback fixtures of the momentum review. Their tails follow steps of 40,
  // 40 and 30 px, or two 100 px steps that fold a section, at 60 Hz from the last one.
  const frames = (
    sizes: number[],
    t0: number,
    stamp = (t: number): number => t
  ): Events =>
    sizes.map((size, n) => [stamp(t0 + ((n + 1) * 1000) / 60), size, 0, 0]);
  const PUSHED = every(16, [40, 40, 30]);
  const WHOLE_PX = [
    20, 18, 16, 14, 12, 10, 9, 8, 7, 6, 5, 5, 4, 4, 4, 3, 3, 3, 3, 2, 2, 2, 2, 2
  ].concat(Array(30).fill(1));

  it('fallback rules: a whole-px tail stays let-go to its end, at the list end and after a fold', () => {
    expect(runs(replay([...PUSHED, ...frames(WHOLE_PX, 32)]))).toBe(
      'N M H10 G45'
    );
    const folded = [60, 55, 50, 45, 40, 35, 30, 25, ...WHOLE_PX];
    expect(
      runs(replay([...every(16, [100, 100]), ...frames(folded, 16)]))
    ).toBe('N M H10 G52');
  });

  it('fallback rules: a tail stamped in whole ms stays let-go to its end', () => {
    const tail = Array.from({ length: 60 }, (_, n) => 20 * 0.955 ** n);
    for (const t0 of [32, 5032]) {
      expect(
        runs(
          replay([...later(PUSHED, t0 - 32), ...frames(tail, t0, Math.floor)])
        )
      ).toBe('N M H9 G52');
    }
  });

  it('fallback rules: equal steps after a fall stay a brake to their end', () => {
    const equal = [20, ...Array(30).fill(10)];
    expect(runs(replay([...PUSHED, ...frames(equal, 32)]))).toBe('N M H5 B27');
  });

  it('fallback rules: a coast-out at 120 Hz stays let-go to its end', () => {
    const push = Array.from({ length: 20 }, (_, n) => 15 + (n % 2));
    const tail = Array.from({ length: 120 }, (_, n) => 15 * 0.975 ** n);
    const events = every(25 / 3, [...push, ...tail]);
    expect(runs(replay(events))).toMatch(/^N [HM\d ]+ G\d+$/);
  });
});

describe('SwipeReader for a mouse and slow drags', () => {
  /** Each event's reading, with * on a mouse notch. */
  function flags(events: Events, reader = new SwipeReader()): string {
    return events
      .map(event => {
        const reading = runs(replay([event], reader));
        return reader.notch ? `${reading}*` : reading;
      })
      .join(' ');
  }

  it('notch rule: equal mouse notches read hand-mouse at any speed, and each is a notch', () => {
    expect(flags(every(16, Array(6).fill(100)))).toBe('N* M* M* M* M* M*');
    const slowing = timed('0:-100 40:-100 80:-100 120:-100 160:-100');
    expect(flags(slowing)).toBe('N* M* M* M* M*');
    expect(flags(slowing, withSignal())).toBe('N* M* M* M* M*');
    expect(flags(timed('0:100 16:100 16:0'))).toBe('N* M* L');
    // The other way, and a first step repeated after a lift, as a coast-out and a rise.
    expect(flags(timed('0:100 16:100 16:-100'))).toBe('N* M* N*');
    expect(flags(timed('0:100 50:0 61:100 61:20 61:100'))).toBe('N* L G* G N*');
  });

  it('notch rule: the first step is at least 4 px', () => {
    expect(flags(every(16, [4, 4, 8, 4]))).toBe('N* M* H M*');
    expect(flags(every(16, [3.99, 3.99]))).toBe('N M');
  });

  it('notch rule: merged notches of 2 or 3 keep the next equal steps notches, and any other step ends that', () => {
    expect(flags(every(16, [100, 200, 100, 300, 100]))).toBe('N* H M* H M*');
    expect(flags(every(16, [100, 400, 100, 100]))).toBe('N* H M M');
    expect(flags(every(16, [100, 150, 100, 100]))).toBe('N* H M M');
    expect(flags(every(16, [100, 50, 100, 100]))).toBe('N* H M M');
    // A new swipe starts the rule again.
    expect(flags(every(16, [100, 150, 100, -100, -100]))).toBe('N* H M N* M*');
    expect(flags(timed('0:100 16:100 170:2 16:2'))).toBe('N* M* N M');
    // Coast-out steps count too.
    expect(flags(timed('0:100 16:100 5:0 20:150 20:100'))).toBe('N* M* L G G');
  });

  it('notch rule: rounding does not end it, but 0.0002 px in 200 px does', () => {
    // At display scale 1.75 as 64-bit numbers, and at scale 1.5 as 32-bit numbers.
    expect(300 / 1.75 / (100 / 1.75)).not.toBe(3);
    expect(flags(every(16, [100 / 1.75, 300 / 1.75, 100 / 1.75]))).toBe(
      'N* H M*'
    );
    const [one, three] = [Math.fround(100 / 1.5), Math.fround(300 / 1.5)];
    expect([one, three]).toEqual([66.66666412353516, 200]);
    expect(flags(every(16, [one, three, one]))).toBe('N* H M*');
    expect(flags(every(16, [100, 200.0002, 100]))).toBe('N* H M');
  });

  it.each([
    ['0:4 16:0 66:25 61:25 61:4', 'N* L G G N*'],
    ['0:75 1:0 100:75 100:75 50:5', 'N* L G* G* N*'],
    ['0:100 1:0 61:100 100:100 100:100', 'N* L G* G* G*'],
    ['0:1 8:0 61:5 61:5 61:1', 'N L G G G'],
    ['0:4 8:0 51:4 20:4 20:25', 'N* L G* G* G'],
    ['0:10 20:0 20:30 1:200', 'N* L G G'],
    ['0:5 61:10 150:10', 'N* H B'],
    ['0:5 61:10 150:10 90:5 51:10', 'N* H B B* N*'],
    ['0:25 51:75 51:50 61:50', 'N* H H G'],
    ['0:25 100:75 20:75 100:50 20:0 100:50', 'N* H H B L B']
  ])(
    'mouse rule: a first step repeated, its multiples and 1 px steps follow every other rule (%s)',
    (pairs, expected) => {
      expect(flags(timed(pairs))).toBe(expected);
    }
  );

  it('line mode rule: a line is 16 px, the hand reads hand-mouse, and every step is a notch, also in a brake or a coast-out', () => {
    const lines = every(50, [-3, -1, -7, -0.05], 1);
    expect(flags(lines)).toBe('N* M* M* M*');
    expect(flags(lines, withSignal())).toBe('N* M* M* M*');
    // A gap and the other way start a swipe.
    expect(flags([...lines, [311, -3, 1, 0], [320, 2, 1, 0]])).toBe(
      'N* M* M* M* N* N*'
    );
    // In line mode, the recordings keep their starts, lifts and coast-outs.
    for (const events of TRACES) {
      const inLines = events.map(([t, deltaY, , deltaX]) => [
        t,
        deltaY / 16,
        1,
        deltaX
      ]);
      expect(replay(inLines)).toEqual(
        replay(events).map(reading =>
          reading === 'hand' ? 'hand-mouse' : reading
        )
      );
    }
    // Also a small first one, after a lift in line mode, and in a brake.
    const lift = [50, 0, 1, 0];
    expect(flags([[0, 0.1, 1, 0], lift, [60, 3, 1, 0]])).toBe('N* L G*');
    expect(flags([...every(50, [30, 100, 50]), [150, 1, 1, 0]])).toBe(
      'N* H B B*'
    );
    const inLine = (held: string, reader?: SwipeReader): string => {
      const events = timed(held);
      const t = events[events.length - 1][0] + 20;
      return flags([...events, [t, 1, 1, 0]], reader).slice(-2);
    };
    for (const tail of ['', ' 5:0', ' 5:0 61:66']) {
      const brake = `0:30 50:100 50:50${tail}`;
      expect(inLine(brake)).toBe('B*');
      expect(inLine(brake, withSignal())).toBe('B*');
      expect(inLine(`0:30 50:100 50:75 50:65${tail}`)).toBe('G*');
    }
    // The hold rule, and the rise that ends a brake, work in line mode too.
    expect(
      flags([
        [0, 20, 1, 0],
        [100, 0, 1, 0],
        [101, 65, 1, 0]
      ])
    ).toBe('N* L N*');
    expect(
      flags([
        [0, 10, 1, 0],
        [150, 12, 1, 0],
        [210, 6, 0, 0],
        [218, 12, 1, 0]
      ])
    ).toBe('N* M* B N*');
    expect(exposed('dy', lines)).toEqual([-48, -16, -112, -0.8]);
    expect(exposed('speed', lines)[2]).toBe(2.24);
    // The accepted page converts only lines, so a delta in pages keeps its number.
    expect(exposed('dy', every(50, [3, -2], 2))).toEqual([3, -2]);
  });

  it('notch rule: a slow drag never reads as a brake or a let-go, and no step of 1 to 3 px is a notch', () => {
    const drag = every(16.7, [2, 2, 3, 2, 2, 3, 2, 2, 3, 2, 2, 3]);
    const readings = 'N M H M2 H M2 H M2 H';
    expect(runs(replay(drag))).toBe(readings);
    expect(runs(replay(drag, withSignal()))).toBe(readings);
    expect(exposed('notch', drag)).not.toContain(true);
    // Larger steps vary, so they are no notches after the first one.
    expect(flags(every(16.7, [5, 4, 5, 5, 4, 5]))).toBe('N* H M M H M');
  });

  it('notch rule: the touchpad steps of the recordings are no notches after the second step', () => {
    for (const events of ALL) {
      const readings = replay(events);
      const notches = exposed('notch', events);
      let first = 0;
      readings.forEach((reading, i) => {
        first = reading === 'new-swipe' ? i : first;
        expect(notches[i] && i > first + 1).toBe(false);
      });
    }
  });
});

describe('SwipeReader work per event', () => {
  /** The most time differences and distances that one event of these takes. */
  function most(events: Events): number {
    const { round, abs } = Math;
    const reader = new SwipeReader();
    let steps = 0;
    let max = 0;
    Math.round = x => ((steps += 1), round(x));
    Math.abs = x => ((steps += 1), abs(x));
    try {
      for (const event of events) {
        steps = 0;
        replay([event], reader);
        max = Math.max(max, steps);
      }
    } finally {
      Math.round = round;
      Math.abs = abs;
    }
    return max;
  }
  const swipe = (ms: number, count: number): Events =>
    every(
      ms,
      Array.from({ length: count }, (_, n) => 20 + (n % 7))
    );

  it('work rule: a swipe of 5000 events takes no more work per event than a short one, and each event uses at most 128 of its steps', () => {
    for (const ms of [1000 / 60, 1000 / 120, 1]) {
      expect(most(swipe(ms, 5000))).toBe(most(swipe(ms, 100)));
    }
    expect(most(swipe(1000 / 60, 5000))).toBeLessThan(20);
    // Even when no time passes: a time difference and a distance for each of the 127
    // steps before the event, and 4 for the event itself.
    expect(most(swipe(0, 5000))).toBeLessThanOrEqual(258);
  });

  it('work rule: 2538 steps per second are few enough to read a brake', () => {
    // 127 steps of 0.394 ms are just over one window.
    const events = every(0.394, [
      ...Array.from({ length: 300 }, (_, n) => 3 + (n % 2)),
      ...Array(100).fill(1)
    ]);
    expect(runs(replay(events))).toMatch(/ B\d+$/);
  });
});
