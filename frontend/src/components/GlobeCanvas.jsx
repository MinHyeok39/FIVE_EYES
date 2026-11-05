import {useEffect, useRef} from 'react';
import {feature} from 'topojson-client';
import land from 'world-atlas/land-110m.json';
import {GlobeRenderer} from '../lib/globeRenderer';

const LAND = feature(land, land.objects.land);

/** World land outlines are bundled with this lazy chunk, so the console never loads them. */
export default function GlobeCanvas({rendererRef, marker, arcs, onChange}) {
  const stage = useRef(null), sky = useRef(null), globe = useRef(null);

  useEffect(() => {
    const renderer = new GlobeRenderer(sky.current, globe.current, LAND, onChange);
    rendererRef.current = renderer;
    globe.current.renderer = renderer; // Read by the frame-time check in the browser test.
    const observer = new ResizeObserver(([entry]) => renderer.resize(entry.contentRect.width, entry.contentRect.height));
    observer.observe(stage.current);
    renderer.sync();
    return () => {
      observer.disconnect();
      renderer.destroy();
      rendererRef.current = null;
    };
  }, []);

  useEffect(() => { rendererRef.current?.setMarker(marker); }, [marker]);
  useEffect(() => { rendererRef.current?.setArcs(arcs); }, [arcs]);

  return (
    <div className="globe-stage" ref={stage} role="img" aria-label={arcs.length ? '세계 위협 지구본' : '세계 위협 지구본, 허니팟 센서 미연결 상태'}>
      <canvas ref={sky} className="globe-layer" />
      <canvas ref={globe} className="globe-layer" />
    </div>
  );
}
