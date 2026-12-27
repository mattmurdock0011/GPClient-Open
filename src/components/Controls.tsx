import type { ReactNode } from "react";

interface SwitchRowProps {
  id: string;
  title: string;
  description: string;
  checked: boolean;
  onLabel: string;
  offLabel: string;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}

export function SwitchRow({
  id,
  title,
  description,
  checked,
  onLabel,
  offLabel,
  disabled,
  onChange,
}: SwitchRowProps) {
  return (
    <div className="setting-row setting-row-inline">
      <div className="setting-copy">
        <label htmlFor={id} className="setting-title">
          {title}
        </label>
        <span className="setting-desc">{description}</span>
      </div>
      <div className="setting-control setting-control-inline">
        <label className="switch-wrap" htmlFor={id}>
          <span className="switch-state-label">{checked ? onLabel : offLabel}</span>
          <input
            id={id}
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={checked}
            disabled={disabled}
            onChange={(e) => onChange(e.target.checked)}
          />
        </label>
      </div>
    </div>
  );
}

interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  icon?: ReactNode;
}

interface SegmentedControlProps<T extends string> {
  ariaLabel: string;
  value: T;
  options: SegmentedOption<T>[];
  onChange: (value: T) => void;
}

export function SegmentedControl<T extends string>({
  ariaLabel,
  value,
  options,
  onChange,
}: SegmentedControlProps<T>) {
  return (
    <div className="segmented" role="radiogroup" aria-label={ariaLabel}>
      {options.map((opt) => {
        const selected = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={selected}
            className="segmented-btn"
            onClick={() => onChange(opt.value)}
          >
            {opt.icon}
            <span>{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}
