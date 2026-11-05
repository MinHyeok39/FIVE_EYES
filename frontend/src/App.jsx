import {Suspense, lazy, useEffect, useState} from 'react';
import {api} from './api';
import ConsoleLayout from './components/ConsoleLayout';
import ErrorBoundary from './components/ErrorBoundary';
import Login from './components/Login';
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
  if (pathname === '/intro') return <ErrorBoundary><Suspense fallback={null}><IntroPage auth={auth} search={search} /></Suspense></ErrorBoundary>;
  if (pathname === '/') return null;
  return <ConsoleLayout auth={auth} username={username} pathname={pathname} search={search} onLogout={() => setAuth('')} />;
}
