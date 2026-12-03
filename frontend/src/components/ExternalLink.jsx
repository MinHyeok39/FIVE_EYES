import {ArrowUpRight} from 'lucide-react';
import {NEW_TAB_NOTE} from '../lib/externalTools';

/**
 * A button that opens an outside tool in a new tab (lib/externalTools). Without an address there is no button.
 * The new page gets neither this window nor where it came from (noopener noreferrer), and signs in by itself.
 */
export default function ExternalLink({href, children, className = 'ext-link', title = NEW_TAB_NOTE}) {
  if (!href) return null;
  return (
    <a className={className} href={href} target="_blank" rel="noopener noreferrer" title={title}>
      {children}<ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" /><span className="sr-only"> ({NEW_TAB_NOTE})</span>
    </a>
  );
}
