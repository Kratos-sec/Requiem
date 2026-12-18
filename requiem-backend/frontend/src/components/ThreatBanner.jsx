export default function ThreatBanner({ risk, rating }) {
  return (
    <section className="col-span-12 rounded-xl border border-[#e5dfd3] bg-white/70 p-4">
      <p className="font-bold text-[#721c24]">TLS security — {risk || rating || 'Unknown'}</p>
      <p className="text-xs text-gray-600 mt-1">Review the findings and completed checks for each asset.</p>
    </section>
  );
}
