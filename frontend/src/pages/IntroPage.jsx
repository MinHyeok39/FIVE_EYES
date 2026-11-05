import {Globe} from 'lucide-react';
import Link from '../components/Link';

export default function IntroPage({search}) {
  return (
    <div className="intro-placeholder">
      <Globe size={32} strokeWidth={1.5} />
      <h1>World Threat</h1>
      <p>지구본 인트로 화면은 다음 단계(P4)에서 구현합니다. 표시할 데이터는 아직 없습니다.</p>
      <Link className="enter-button" to={'/console' + search}>관제 콘솔 진입 →</Link>
    </div>
  );
}
