// Daily SOC report helpers. A report day is a KST calendar day whatever the browser's time zone; the server checks every limit again.
export const DAILY_PATH = '/api/reports/daily';
export const COMMENT_MAX = 2000;
// The previous day must start inside Splunk's 30-day lookback, so the oldest day is 28 days back (the server has the exact rule).
export const LOOKBACK_DAYS = 28;
export const TODAY_NOTE = '오늘은 00:00부터 미리보기 시각까지 집계하고, 전일도 같은 시각까지 잘라 비교합니다(동시간대 비교).';
const DAY_MS = 86400000;
const KST_MS = 9 * 3600000;

export const kstDate = ms => new Date(ms + KST_MS).toISOString().slice(0, 10);
export const shiftDate = (day, days) => new Date(Date.parse(day + 'T00:00:00Z') + days * DAY_MS).toISOString().slice(0, 10);

/** Default is yesterday, the last finished day. */
export function reportDates(now = Date.now()) {
  const today = kstDate(now);
  return {today, yesterday: shiftDate(today, -1), min: shiftDate(today, -LOOKBACK_DAYS), max: today};
}

/** '' when the day can be asked for, otherwise why not. */
export function dateProblem(day, dates) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day || '') || Number.isNaN(Date.parse(day + 'T00:00:00Z'))) return '날짜를 고르세요';
  if (day > dates.max) return '미래 날짜로는 만들 수 없습니다';
  if (day < dates.min) return `전일이 조회 가능 기간 밖입니다. ${dates.min} 이후를 고르세요`;
  return '';
}

/** A new day starts with an empty comment, so one day's remarks never end up in another day's report. */
export const changeDay = (draft, day) => (day === draft.day ? draft : {day, comment: ''});

export const dailyPreviewUrl = day => `${DAILY_PATH}?date=${encodeURIComponent(day)}`;
export const dailyFileName = (day, format) => `FIVE_EYES-일일관제보고서-${day}.${format}`;

/** Today's file is made for the preview's window (as_of), so the file and the preview show the same numbers. */
export function dailyBody(day, format, comment, preview) {
  const body = {date: day, format, comment: comment || ''};
  if (preview?.today && preview.date === day) body.as_of = preview.as_of;
  return body;
}

/** The tables the preview could not fill, to name them next to the download. */
export const failedTables = preview => (preview?.failed?.length ? `조회 실패한 표: ${preview.failed.join(', ')}. 파일에도 "조회 실패"로 표시됩니다.` : '');

export const levelLabel = level => (level === 'warning' ? '경고' : '정보');
