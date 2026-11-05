import {useState} from 'react';
import DetectionsPanel from '../components/DetectionsPanel';

export default function DetectionsPage({data, onPickSid}) {
  const [sidEngine, setSidEngine] = useState('all');
  return <DetectionsPanel data={data} sidEngine={sidEngine} onSidEngine={setSidEngine} onPickSid={onPickSid} />;
}
