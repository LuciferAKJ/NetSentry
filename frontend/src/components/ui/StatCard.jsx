export default function StatCard({ title, value, subtitle, icon: Icon, accent = "blue" }) {
  const accentMap = {
    blue: "text-[#89CEFF]",
    green: "text-[#4ADE80]",
    red: "text-[#F87171]",
    amber: "text-[#FBBF24]",
  };
  const iconCls = accentMap[accent] || accentMap.blue;

  return (
    <div className="ns-card p-4 transition-colors duration-150 hover:border-[#3E4850]">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium text-[#88929B]">
            {title}
          </p>
          <p className="font-display ns-tabular mt-1.5 truncate text-2xl font-semibold tracking-tight text-[#DDE2F8]">
            {value}
          </p>
          {subtitle ? (
            <p className="ns-tabular mt-1 truncate text-xs text-[#BEC8D2]">
              {subtitle}
            </p>
          ) : null}
        </div>
        {Icon ? (
          <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconCls}`} strokeWidth={1.5} aria-hidden="true" />
        ) : null}
      </div>
    </div>
  );
}
