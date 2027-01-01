import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { IconCheck, IconChevronsUpDown } from "./Icons";

export interface SelectOption<T extends string> {
  value: T;
  label: string;
  meta?: string;
}

interface AppSelectProps<T extends string> {
  id: string;
  value: T;
  options: SelectOption<T>[];
  onChange: (value: T) => void;
  disabled?: boolean;
  fullWidth?: boolean;
  ariaLabel?: string;
}

interface MenuGeometry {
  left: number;
  width: number;
  top?: number;
  bottom?: number;
  maxHeight: number;
}

/**
 * Accessible, cross-platform dropdown (combobox + listbox) that renders cleanly
 * inside dark/light Windows WebView2, macOS WKWebView, Linux WebKitGTK, and <dialog> layers.
 */
export function AppSelect<T extends string>({
  id,
  value,
  options,
  onChange,
  disabled = false,
  fullWidth = false,
  ariaLabel,
}: AppSelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [highlightedIdx, setHighlightedIdx] = useState<number>(() =>
    Math.max(0, options.findIndex((o) => o.value === value))
  );
  const [geometry, setGeometry] = useState<MenuGeometry | null>(null);

  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();

  const selectedIndex = Math.max(0, options.findIndex((o) => o.value === value));
  const selectedOption = options[selectedIndex] ?? options[0];

  useLayoutEffect(() => {
    if (!open || !triggerRef.current) return;

    const computePosition = () => {
      const trigger = triggerRef.current;
      if (!trigger) return;
      const rect = trigger.getBoundingClientRect();
      const gap = 5;
      const spaceBelow = window.innerHeight - rect.bottom - 12;
      const spaceAbove = rect.top - 12;
      const desiredHeight = Math.min(280, options.length * 38 + 12);
      const openUpward = spaceBelow < Math.min(desiredHeight, 180) && spaceAbove > spaceBelow;

      const width = Math.max(rect.width, 190);
      const maxLeft = Math.max(8, window.innerWidth - width - 8);
      const left = Math.min(Math.max(8, rect.left), maxLeft);

      if (openUpward) {
        setGeometry({
          left,
          width,
          bottom: window.innerHeight - rect.top + gap,
          maxHeight: Math.max(88, Math.min(280, spaceAbove - gap)),
        });
      } else {
        setGeometry({
          left,
          width,
          top: rect.bottom + gap,
          maxHeight: Math.max(88, Math.min(280, spaceBelow - gap)),
        });
      }
    };

    computePosition();
    window.addEventListener("resize", computePosition);
    window.addEventListener("scroll", computePosition, true);
    return () => {
      window.removeEventListener("resize", computePosition);
      window.removeEventListener("scroll", computePosition, true);
    };
  }, [open, options.length]);

  useEffect(() => {
    if (!open) return;

    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (rootRef.current?.contains(target)) return;
      setOpen(false);
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, [open]);

  // Clamp highlightedIdx if options array shrinks dynamically
  useEffect(() => {
    if (options.length === 0) {
      setHighlightedIdx(0);
    } else if (highlightedIdx >= options.length) {
      setHighlightedIdx(options.length - 1);
    }
  }, [highlightedIdx, options.length]);

  // Keep highlighted item scrolled into view
  useEffect(() => {
    if (!open || !menuRef.current) return;
    const activeEl = menuRef.current.querySelector<HTMLElement>(`[data-opt-idx="${highlightedIdx}"]`);
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [open, highlightedIdx]);

  const openMenu = (initialIndex = selectedIndex) => {
    if (disabled) return;
    setHighlightedIdx(initialIndex);
    setOpen(true);
  };

  const commitIndex = (idx: number) => {
    const opt = options[idx];
    if (!opt) return;
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled || options.length === 0) return;

    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (!open) {
        openMenu(selectedIndex);
      } else {
        setHighlightedIdx((prev) => (prev + 1) % options.length);
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        openMenu(selectedIndex);
      } else {
        setHighlightedIdx((prev) => (prev - 1 + options.length) % options.length);
      }
    } else if (e.key === "Home" && open) {
      e.preventDefault();
      setHighlightedIdx(0);
    } else if (e.key === "End" && open) {
      e.preventDefault();
      setHighlightedIdx(options.length - 1);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (open) {
        commitIndex(highlightedIdx);
      } else {
        openMenu(selectedIndex);
      }
    } else if (e.key === "Tab" && open) {
      setOpen(false);
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ch = e.key.toLowerCase();
      const start = ((open ? highlightedIdx : selectedIndex) + 1) % options.length;
      let idx = -1;
      for (let offset = 0; offset < options.length; offset++) {
        const cand = (start + offset) % options.length;
        if (options[cand].label.toLowerCase().startsWith(ch)) {
          idx = cand;
          break;
        }
      }
      if (idx >= 0) {
        if (open) setHighlightedIdx(idx);
        else onChange(options[idx].value);
      }
    }
  };

  return (
    <div ref={rootRef} className={`app-select ${fullWidth ? "full-width" : ""}`}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={
          open && options[highlightedIdx] ? `${listboxId}-opt-${highlightedIdx}` : undefined
        }
        aria-label={ariaLabel}
        disabled={disabled}
        className={`app-select-trigger ${open ? "open" : ""}`}
        onClick={() => (open ? setOpen(false) : openMenu(selectedIndex))}
        onKeyDown={handleTriggerKeyDown}
      >
        <span className="app-select-value">
          <span className="app-select-label" title={selectedOption?.label}>
            {selectedOption?.label}
          </span>
          {selectedOption?.meta && <span className="app-select-meta">{selectedOption.meta}</span>}
        </span>
        <IconChevronsUpDown size={14} className="app-select-chevron" />
      </button>

      {open && geometry && (
        <div
          ref={menuRef}
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className="app-select-menu"
          style={{
            left: geometry.left,
            width: geometry.width,
            top: geometry.top,
            bottom: geometry.bottom,
            maxHeight: geometry.maxHeight,
          }}
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isHighlighted = idx === highlightedIdx;
            return (
              <button
                key={opt.value}
                id={`${listboxId}-opt-${idx}`}
                type="button"
                role="option"
                tabIndex={-1}
                aria-selected={isSelected}
                data-opt-idx={idx}
                className={`app-select-option ${isSelected ? "selected" : ""} ${
                  isHighlighted ? "highlighted" : ""
                }`}
                onMouseEnter={() => setHighlightedIdx(idx)}
                onClick={() => commitIndex(idx)}
              >
                <span className="app-select-option-check" aria-hidden="true">
                  {isSelected && <IconCheck size={14} />}
                </span>
                <span className="app-select-option-label" title={opt.label}>
                  {opt.label}
                </span>
                {opt.meta && <span className="app-select-option-meta">{opt.meta}</span>}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
