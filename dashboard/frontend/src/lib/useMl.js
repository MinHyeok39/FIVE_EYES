import {useApi} from './useApi';
import {useConsole} from './console';
import {showAiColumn, webKeys} from './ml';

// AI 위험도(실시간 연동 2단계) 조회 훅. useData가 아니라 useApi를 쓴다: AI 조회 실패가 화면 위 연결 상태·오류 띠를
// 바꾸지 않게(이벤트·경보 화면은 AI와 따로). 꺼짐·DEMO·조회 실패면 meta가 null이고, 그러면 어느 화면도 AI를 그리지 않는다.
export const ML_META_PATH = '/api/ml/meta';
export const MAX_SUMMARY_SOURCES = 10;  // 백엔드 queries_ml.MAX_SUMMARY_SOURCES와 같음
export const liveMeta = data => (data?.enabled && data.mode === 'live' ? data : null);

export function useMlMeta() {
  const {auth} = useConsole();
  return liveMeta(useApi(ML_META_PATH, auth).data);
}

/** 이벤트 목록의 웹 행 점수. 웹 행이 없으면 요청하지 않고 null(E7). */
export function useWebRisk(rows, meta) {
  const {auth, tick} = useConsole();
  const keys = showAiColumn(rows, meta) ? webKeys(rows) : [];
  const state = useApi(keys.length ? `/api/ml/web-risk?keys=${keys.join(',')}` : null, auth, tick);
  return keys.length ? {meta, items: state.data?.items || {}, state, loading: state.loading} : null;
}
