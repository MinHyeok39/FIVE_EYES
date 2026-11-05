import {ArrowUpRight, Shield} from 'lucide-react';

export default function Login({onSubmit, error}) {
  return (
    <div className="login">
      <form onSubmit={onSubmit}>
        <Shield size={32} strokeWidth={1.5} />
                <h1>FIVE_EYES<span>보안 관제 콘솔</span></h1>
        <label>사용자 이름<input name="username" defaultValue="analyst" autoComplete="username" required /></label>
        <label>대시보드 비밀번호<input name="password" type="password" autoComplete="current-password" required /></label>
        {error && <p role="alert" className="error">{error}</p>}
        <button className="primary">관제 콘솔 접속 <ArrowUpRight size={16} /></button>
        <small>대시보드 계정으로 로그인하세요. Splunk 인증은 서버에서 처리됩니다.</small>
      </form>
    </div>
  );
}
