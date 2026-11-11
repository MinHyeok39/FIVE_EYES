import {useEffect, useRef} from 'react';
import {feature, mesh} from 'topojson-client';
import countries from 'world-atlas/countries-110m.json';
import simConfig from '../data/attackSim.json';
import labelFixes from '../data/mapLabels.json';
import {AttackFlow} from '../lib/attackFlow';
import {SimulatedFeed, TYPE_KEYS} from '../lib/attackSim';
import {labelCandidates} from '../lib/mapLabels';
import {MapStage} from '../lib/mapStage';

// Bundled with this lazy chunk, so the console never loads them: land and coastline, inner borders, country names.
const MAP = {
  land: feature(countries, countries.objects.land),
  borders: mesh(countries, countries.objects.countries, (a, b) => a !== b),
  labels: labelCandidates(feature(countries, countries.objects.countries).features, labelFixes.positions),
};

/** The four line colours of the simulated map in one line, for the help panel (the legend panel was removed, 10-4). */
export function TrailKey() {
  return (
    <span className="trail-key">
      {TYPE_KEYS.map(key => (
        <span key={key} style={{'--dot': simConfig.types[key].color}}><i aria-hidden="true" />{simConfig.types[key].label}</span>
      ))}
    </span>
  );
}

/**
 * The simulated attack map (P7-1 A): globe or flat view, one flow for both. Simulated only; the intro's real-data panels
 * never read from here. Dragging turns the globe.
 */
export default function AttackMap({stageRef, view, simOn, marker, onChange}) {
  const stage = useRef(null), sky = useRef(null), globe = useRef(null), flat = useRef(null), drag = useRef(null);

  useEffect(() => {
    const flow = new AttackFlow(new SimulatedFeed(simConfig), simConfig);
    const s = new MapStage({sky: sky.current, globe: globe.current, flat: flat.current}, MAP, flow, simConfig.regions, view, onChange);
    stageRef.current = s;
    stage.current.stage = s; // Read by the frame-time check in the browser test.
    const observer = new ResizeObserver(([entry]) => s.resize(entry.contentRect.width, entry.contentRect.height));
    observer.observe(stage.current);
    s.sync();
    return () => {
      observer.disconnect();
      s.destroy();
      stageRef.current = null;
    };
  }, []);

  useEffect(() => { stageRef.current?.setView(view); }, [view]);
  useEffect(() => { stageRef.current?.setSim(simOn); }, [simOn]);
  useEffect(() => { stageRef.current?.setMarker(marker); }, [marker]);

  const down = e => {
    if (e.button !== 0 || !stageRef.current?.canDrag) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    drag.current = {x: e.clientX, y: e.clientY};
    stageRef.current.dragStart();
  };
  const move = e => {
    if (!drag.current) return;
    stageRef.current?.dragBy(e.clientX - drag.current.x, e.clientY - drag.current.y);
    drag.current = {x: e.clientX, y: e.clientY};
  };
  const up = () => {
    if (!drag.current) return;
    drag.current = null;
    stageRef.current?.dragEnd();
  };

  const name = view === 'flat' ? '공격 지도 평면도' : '공격 지도 지구본';
  return (
    <div className={'globe-stage view-' + view} ref={stage} role="img" aria-label={`${name}, ${simOn ? '시연용 가상 데이터' : '가상 공격 꺼짐 · 센서 미연결'}`}
         onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={up}>
      <canvas ref={sky} className="globe-layer" />
      <canvas ref={globe} className="globe-layer" />
      <canvas ref={flat} className="globe-layer" />
    </div>
  );
}
