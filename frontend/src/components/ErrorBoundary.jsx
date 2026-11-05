import {Component} from 'react';

/** A lazy screen can fail to load after a rebuild removes its old chunk. Say so instead of leaving a blank page. */
export default class ErrorBoundary extends Component {
  state = {failed: false};

  static getDerivedStateFromError() {
    return {failed: true};
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return <div className="error" role="alert">화면을 불러오지 못했습니다. 새로고침한 뒤 다시 로그인해 주세요.</div>;
  }
}
