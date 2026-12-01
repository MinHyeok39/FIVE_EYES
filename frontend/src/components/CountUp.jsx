import {createElement, useLayoutEffect, useRef} from 'react';
import {bezier, countPlan, cssMotion, entranceLeft, reducedMotion, runCount, tabHidden} from '../lib/motion';

/**
 * A big number that counts to its value: from 0 the first time it shows on a screen, from the number already there
 * when the value changes; the same value does not move. The element's text is always the final value in its usual
 * format (`format` is the screen's own function), so a screen reader, a test and the layout never see a passing value.
 * A value that is not a number shows `fallback` as it is. After such a gap (a filter change shows a dash for a moment)
 * the next number counts from the last one shown.
 * On a screen that is still coming in (a menu change with the data already there) the start value is shown and the
 * count begins once the number's row is fully in, so the count is seen from its first step.
 */
export default function CountUp({as = 'span', value, format = String, fallback = '—', className, ...rest}) {
  const numeric = typeof value === 'number' && Number.isFinite(value);
  const node = useRef(null), shown = useRef(null);
  useLayoutEffect(() => {
    if (!numeric || !node.current) return undefined;
    const motion = cssMotion();
    const plan = countPlan(shown.current, value, {reduced: reducedMotion(), hidden: tabHidden(), first: motion.countFirst, update: motion.countUpdate});
    if (!plan) {
      shown.current = value;
      return undefined;
    }
    return runCount(node.current, plan, format, {curve: bezier(motion.easeOut), painted: n => { shown.current = n; }, hold: entranceLeft(node.current)});
  }, [value, numeric]);
  return createElement(as, {className: className ? 'countup ' + className : 'countup', ...rest, ref: node}, numeric ? format(value) : fallback);
}
