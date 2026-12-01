import {createRoot} from 'react-dom/client';
import '@fontsource/noto-sans-kr/400.css';
import '@fontsource/noto-sans-kr/500.css';
import '@fontsource/noto-sans-kr/700.css';
import '@fontsource/roboto-mono/400.css';
import '@fontsource/roboto-mono/500.css';
import './styles/tokens.css';
import './style.css';
import './styles/mdr.css';
import './styles/login.css';
import './styles/shell.css';
import './styles/skin.css';
import './styles/motion.css';
import App from './App';
import {applySkin} from './lib/skin';

// ?skin=a|b (screen check): marked before the first paint, so no screen is drawn in the usual colors first.
applySkin(window.location.search, document.documentElement);
createRoot(document.getElementById('root')).render(<App />);
