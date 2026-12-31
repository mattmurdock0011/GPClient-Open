import { useRef, type ReactNode } from "react";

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
  const descId = `${id}-desc`;
  return (
    <div className="setting-row setting-row-inline">
      <div className="setting-copy">
        <label htmlFor={id} className="setting-title">
          {title}
        </label>
        <span id={descId} className="setting-desc">
          {description}
        </span>
      </div>
      <div className="setting-control setting-control-inline">
        <label className="switch-wrap" htmlFor={id}>
          <span className="switch-state-label" aria-hidden="true">
            {checked ? onLabel : offLabel}
          </span>
          <input
            id={id}
            type="checkbox"
            role="switch"
            aria-describedby={descId}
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
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const selectedIndex = Math.max(0, options.findIndex((opt) => opt.value === value));

  const moveSelection = (nextIndex: number) => {
    const opt = options[nextIndex];
    if (!opt) return;
    onChange(opt.value);
    btnRefs.current[nextIndex]?.focus();
  };

  return (
    <div className="segmented" role="radiogroup" aria-label={ariaLabel}>
      {options.map((opt, idx) => {
        const selected = opt.value === value;
        const isTabbable = idx === selectedIndex;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              btnRefs.current[idx] = el;
            }}
            type="button"
            role="radio"
            tabIndex={isTabbable ? 0 : -1}
            aria-checked={selected}
            className="segmented-btn"
            onClick={() => onChange(opt.value)}
            onKeyDown={(e) => {
              if (options.length === 0) return;
              if (e.key === "ArrowRight" || e.key === "ArrowDown") {
                e.preventDefault();
                moveSelection((idx + 1) % options.length);
              } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
                e.preventDefault();
                moveSelection((idx - 1 + options.length) % options.length);
              } else if (e.key === "Home") {
                e.preventDefault();
                moveSelection(0);
              } else if (e.key === "End") {
                e.preventDefault();
                moveSelection(options.length - 1);
              }
            }}
          >
            {opt.icon}
            <span>{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}
