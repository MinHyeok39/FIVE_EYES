import {Suspense, lazy, useEffect, useState} from 'react';
import {api} from './api';
import AlertCenter from './components/AlertCenter';
import ConsoleLayout from './components/ConsoleLayout';
import ErrorBoundary from './components/ErrorBoundary';
import Login from './components/Login';
import TransitionOverlay from './components/TransitionOverlay';
import {navigate, useLocation} from './lib/router';

const IntroPage = lazy(() => import('./pages/IntroPage'));

export default function App() {
  const [auth, setAuth] = useState(''), [username, setUsername] = useState(''), [loginError, setLoginError] = useState('');
  const {pathname, search} = useLocation();

  useEffect(() => {
    if (auth && pathname === '/') navigate('/intro' + search, {replace: true});
  }, [auth, pathname, search]);

  async function login(e) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const name = f.get('username');
    const bytes = new TextEncoder().encode(name + ':' + f.get('password'));
    const credential = btoa(String.fromCharCode(...bytes));
    try {
      await api('/api/health', credential);
      setUsername(name);
      setAuth(credential);
      setLoginError('');
    } catch (e) {
      setLoginError(e.message);
    }
  }

  // The credential stays in memory only: a reload asks again and keeps the current URL and its filters.
  if (!auth) return <Login onSubmit={login} error={loginError} />;
  if (pathname === '/') return null;
  // Real-time alerts on every signed-in screen (stage 4): one list and one poll shared by the intro and the console.
  return (
    <>
      <AlertCenter auth={auth} pathname={pathname}>
        {pathname === '/intro'
          ? <ErrorBoundary><Suspense fallback={null}><IntroPage auth={auth} search={search} /></Suspense></ErrorBoundary>
          : <ConsoleLayout auth={auth} username={username} pathname={pathname} search={search} onLogout={() => setAuth('')} />}
      </AlertCenter>
      {/* The intro → console entry cover: outside the route outlet, so it stays through the swap (lib/transition). */}
      <TransitionOverlay />
    </>
  );
}
