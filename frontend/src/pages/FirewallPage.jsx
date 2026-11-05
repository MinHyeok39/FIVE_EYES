import {FirewallActionsPanel, InterfacesPanel} from '../components/ChartPanels';

export default function FirewallPage({data}) {
  return (
    <section className="two-grid">
      <FirewallActionsPanel data={data} />
      <InterfacesPanel data={data} />
    </section>
  );
}
