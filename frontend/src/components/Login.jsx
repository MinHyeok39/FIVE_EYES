import wordmark from '../assets/fiveeyes-wordmark.webp';
import {apertureLevel} from '../lib/loginView';

const currentSearch = () => (typeof window === 'undefined' ? '' : window.location.search);

/**
 * Two columns: the form on the left, the team logo as a large dark picture on the right (styles/login.css draws it).
 * The words "five eyes" and the slogan are a piece of the original artwork, not typed again, so the image carries
 * them as its text. The big logo behind is decoration. A narrow window shows the form only.
 * `search` picks the brightness preview (lib/loginView); nothing here touches how signing in works.
 */
export default function Login({onSubmit, error, search = currentSearch()}) {
  return (
    <div className="login">
      <div className="login-form-col">
        <form onSubmit={onSubmit}>
          <h1>로그인</h1>
          <label>아이디<input name="username" defaultValue="analyst" autoComplete="username" required /></label>
          <label>비밀번호<input name="password" type="password" autoComplete="current-password" required /></label>
          {error && <p role="alert" className="error">{error}</p>}
          <button className="primary">로그인</button>
        </form>
      </div>
      <div className="login-art" data-aperture={apertureLevel(search)}>
        <span className="login-aperture" aria-hidden="true" />
        <img className="login-wordmark" src={wordmark} alt="five eyes — 시선을 모아, 안심을 넓히다" width="681" height="286" loading="lazy" />
      </div>
    </div>
  );
}
