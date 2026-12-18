import { Link } from 'react-router-dom';

const palette = ['#9f4050', '#2475a2', '#8b62a4', '#146e6b', '#9a5d13', '#554263'];
const tones = {
  Unknown: '#94a3b8',
  'Unknown checks': '#94a3b8',
  'Not scored': '#94a3b8',
  'Needs attention': '#b91c1c',
  'Migration needed': '#b91c1c',
  Expired: '#b91c1c',
  'Partial readiness': '#b37413',
  Provisional: '#b37413',
  'Meets baseline': '#047857',
  'PQC observed': '#047857',
  'Suitable strength observed': '#176b8e',
  'Checks with evidence': '#047857',
  Complete: '#047857',
};
const color = (label, index = 0) => tones[label] || palette[index % palette.length];

function ChartLink({ to, label, className, children }) {
  return to ? <Link to={to} aria-label={label} className={`${className} rounded hover:underline focus-visible:outline focus-visible:outline-offset-2`}>{children}</Link>
    : <div className={className}>{children}</div>;
}

function Donut({ data, total }) {
  let end = 0;
  const segments = data.flatMap(([label, count], index) => {
    if (!count) return [];
    const start = end;
    end += count / total * 100;
    return [`${color(label, index)} ${start}% ${end}%`];
  });
  return (
    <div className="relative grid h-24 w-24 shrink-0 place-items-center sm:h-28 sm:w-28" aria-hidden="true">
      <div className="absolute inset-0 rounded-full" style={{ background: `conic-gradient(${segments.join(', ')})` }} />
      <div className="relative grid h-[69%] w-[69%] place-items-center rounded-full bg-[#fdfbf6] text-sm font-bold tabular-nums">{total}</div>
    </div>
  );
}

function SimpleChart({ chart, total }) {
  const { kind, href, unit = 'assets' } = chart;
  const data = kind === 'ranked' ? [...chart.data].sort((a, b) => b[1] - a[1]) : chart.data;
  const maximum = Math.max(1, ...data.map(([, value]) => value));
  const columns = kind === 'columns';

  function row([label, value], index) {
    const destination = value > 0 ? href?.(label) : undefined;
    const bar = (style) => <span aria-hidden="true" className="block rounded-sm" style={{ ...style, backgroundColor: color(label, index) }} />;
    return (
      <li key={label} className="min-w-0">
        {columns ? (
          <ChartLink to={destination} label={`${label}: ${value} ${unit}`} className="flex h-full min-w-0 flex-col items-center text-center text-xs">
            <span className="flex h-24 w-full items-end justify-center gap-1 border-b border-slate-300 px-1" aria-hidden="true">
              {bar({ height: `${value / maximum * 100}%`, width: '60%', maxWidth: '2rem' })}
            </span>
            <strong className="mt-1 tabular-nums">{value}</strong>
            <span className="w-full break-words leading-tight">{label}</span>
          </ChartLink>
        ) : (
          <ChartLink to={destination} label={`${label}: ${value} ${unit}`} className="flex items-center gap-2 py-0.5 text-xs">
            <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-sm" style={{ backgroundColor: color(label, index) }} />
            <span className="min-w-0 flex-1 truncate" title={label}>{label}</span>
            {kind === 'ranked' && <span className="w-1/4 shrink-0">{bar({ width: `${value / maximum * 100}%`, height: '0.45rem' })}</span>}
            <strong className="tabular-nums">{value}</strong>
          </ChartLink>
        )}
      </li>
    );
  }

  if (data.every(([label, value]) => label === 'Unknown' || value === 0)) {
    const hrefUnknown = href?.('Unknown');
    return <p className="text-sm text-slate-600">{hrefUnknown ? <Link to={hrefUnknown} className="underline">All {total} {unit} have unknown evidence.</Link> : `All ${total} ${unit} have unknown evidence.`}</p>;
  }

  return <>
    <div className={kind === 'donut' ? 'flex items-center gap-3' : ''}>
      {kind === 'donut' && <Donut data={data} total={total} />}
      <ul className={columns ? 'grid items-start gap-1' : 'min-w-0 flex-1'} style={columns ? { gridTemplateColumns: `repeat(${data.length}, minmax(0, 1fr))` } : undefined}>
        {(columns ? data : data.slice(0, 6)).map(row)}
      </ul>
    </div>
    {!columns && data.length > 6 && (
      <details className="mt-2 text-xs text-slate-600">
        <summary className="cursor-pointer">Show {data.length - 6} more categories</summary>
        <ul className="mt-1">{data.slice(6).map((entry, index) => row(entry, index + 6))}</ul>
      </details>
    )}
  </>;
}

function SeriesChart({ chart }) {
  const { data, href, series, kind, drilldown } = chart;
  const stacked = kind === 'stacked';
  const maximum = Math.max(1, ...data.map(([, values]) => stacked ? values.reduce((a, b) => a + b, 0) : Math.max(...values)));
  return (
    <>
      <div className="grid gap-2" style={{ gridTemplateColumns: `repeat(${data.length}, minmax(0, 1fr))` }}>
        {data.map(([label, counts]) => {
          const total = counts.reduce((sum, value) => sum + value, 0);
          const summary = series.map((entry, index) => `${entry}: ${counts[index]}`).join(', ');
          const content = <>
            <div aria-hidden="true" className={`flex h-24 items-end justify-center border-b border-slate-300 ${stacked ? 'flex-col-reverse items-center justify-start' : 'gap-0.5'}`}>
              {counts.map((value, index) => <span key={series[index]} className={`block rounded-sm ${stacked ? 'w-3/5 max-w-9' : 'min-w-0 max-w-5 flex-1'}`} style={{ height: `${100 * value / maximum}%`, backgroundColor: color(series[index], index) }} />)}
            </div>
            <span className="mt-1 block break-words text-center text-xs font-medium">{label}</span>
            <span className="block text-center text-xs font-semibold tabular-nums">{total}</span>
          </>;
          return (
            <div key={label} className="min-w-0" title={summary}>
              <ChartLink to={href && total ? href(label) : undefined} label={`${label}: ${summary}`} className="block">
                {content}<span className="sr-only">{summary}</span>
              </ChartLink>
              {drilldown && <ul className="mt-1 space-y-0.5 text-xs">
                {series.map((entry, index) => counts[index] > 0 && <li key={entry}>
                  <Link className="block w-fit text-slate-700 hover:underline" to={drilldown(label, entry)} aria-label={`${label}, ${entry}: ${counts[index]} assets`}>{entry}: {counts[index]}</Link>
                </li>)}
              </ul>}
            </div>
          );
        })}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs">
        {series.map((label, index) => <li key={label} className="flex items-center gap-1">
          <span aria-hidden="true" className="h-2 w-2 rounded-sm" style={{ backgroundColor: color(label, index) }} />{label}
        </li>)}
      </ul>
    </>
  );
}

export function ChartCard({ chart }) {
  const series = Boolean(chart.series);
  const total = chart.assetTotal ?? chart.data.reduce((sum, [, value]) => sum + (series ? value.reduce((a, b) => a + b, 0) : value), 0);
  const unit = chart.unit || 'assets';
  return (
    <article className="min-w-0 rounded-xl border border-[#e5dfd3] bg-[#fdfbf6] p-3 shadow-sm">
      <h3 className="text-sm font-semibold text-[#721c24]">{chart.name}</h3>
      <p className="mb-2 text-xs text-slate-600">{total ? `${total} ${unit}` : `No ${unit} recorded`}</p>
      {total > 0 && (series ? <SeriesChart chart={chart} /> : <SimpleChart chart={chart} total={total} />)}
      {chart.note && <p className="mt-2 text-xs text-slate-600">{chart.note}</p>}
    </article>
  );
}

export function ChartGrid({ title, charts }) {
  return (
    <section className="space-y-2">
      {title && <h2 className="text-base font-semibold text-[#721c24]">{title}</h2>}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
        {charts.map(chart => <ChartCard key={chart.name} chart={chart} />)}
      </div>
    </section>
  );
}
