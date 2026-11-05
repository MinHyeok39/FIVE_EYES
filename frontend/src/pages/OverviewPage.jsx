import Kpis from '../components/Kpis';
import {TrendPanel} from '../components/ChartPanels';

export default function OverviewPage({data}) {
  return (
    <>
      <Kpis data={data} />
      <TrendPanel data={data} />
    </>
  );
}
