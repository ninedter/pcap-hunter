// @ts-check
import { ChartLine } from "@phosphor-icons/react";

export function ChartEmptyState({ label, detail = "The visualization remains available when matching evidence is present." }) {
  return (
    <div className="chart-empty-state">
      <ChartLine size={30} weight="duotone" aria-hidden="true" />
      <strong>{label}</strong>
      <span>{detail}</span>
    </div>
  );
}
