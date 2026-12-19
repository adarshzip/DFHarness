import { useEffect, useState, useRef, type ReactNode, type ButtonHTMLAttributes } from "react";
import { Check, Copy, ChevronRight, PanelLeft, PanelRight } from "lucide-react";

export function IconButton({
  label,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return (
    <button type="button" className="icon-action" aria-label={label} title={label} {...props} />
  );
}

export function Status({ state }: { state: string }) {
  const labels: Record<string, string> = {
    ready: "Ready",
    ingesting: "Processing",
    partial: "Partial",
    failed: "Failed",
    unsupported: "Unsupported",
  };
  return (
    <span className={"state " + state}>
      <i />
      {labels[state] || state}
    </span>
  );
}

export function Disclosure({
  title,
  extra,
  children,
}: {
  title: string;
  extra?: ReactNode;
  children: ReactNode;
}) {
  return (
    <details className="disclosure">
      <summary>
        <ChevronRight size={15} />
        {title}
        <span>{extra}</span>
      </summary>
      <div>{children}</div>
    </details>
  );
}

export function CopyValue({
  value,
  label,
  short,
}: {
  value: string;
  label: string;
  short?: string;
}) {
  const [status, setStatus] = useState("");
  useEffect(() => {
    if (status) {
      const t = setTimeout(() => setStatus(""), 2200);
      return () => clearTimeout(t);
    }
  }, [status]);
  const [full, show] = useState(false);
  return (
    <div className="copy-value">
      {short ? (
        <button
          className="value-toggle mono"
          aria-expanded={full}
          title={value}
          onClick={() => show(!full)}
        >
          {full ? value : short}
        </button>
      ) : (
        <span className="mono">{value}</span>
      )}
      <IconButton
        label={"Copy " + label}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setStatus("Copied");
          } catch {
            setStatus("Copy unavailable");
          }
        }}
      >
        {status === "Copied" ? <Check size={14} /> : <Copy size={14} />}
      </IconButton>
      <span role="status">{status}</span>
    </div>
  );
}

export function bytes(n: number) {
  const i = Math.min(4, Math.floor(Math.log(Math.max(1, n)) / Math.log(1024)));
  return (
    (n / 1024 ** i).toLocaleString("en-US", { maximumFractionDigits: 2 }) +
    " " +
    ["B", "KiB", "MiB", "GiB", "TiB"][i]
  );
}
export function timestamp(s: string) {
  const date = new Date(s);
  if (!Number.isFinite(+date)) return s;
  return (
    date.toLocaleString("en-GB", {
      timeZone: "UTC",
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }) + " UTC"
  );
}

// Mount only on first activation. Separate scroll containers preserve the examiner's place.
export function View({ active, children }: { active: boolean; children: ReactNode }) {
  const [visited, setVisited] = useState(active);
  useEffect(() => {
    if (active) setVisited(true);
  }, [active]);
  return visited || active ? (
    <div className="pane-body" hidden={!active}>
      {children}
    </div>
  ) : null;
}

type Side = "left" | "right";
function getWidth(side: Side) {
  const n = Number(localStorage.getItem("df.width." + side));
  return n > 0 ? n : side === "left" ? 244 : 372;
}
export function usePanels() {
  const [width, setWidth] = useState(window.innerWidth);
  const [sizes, setSizes] = useState(() => ({ left: getWidth("left"), right: getWidth("right") }));
  const [hidden, hide] = useState({ left: false, right: false });
  const [overlay, setOverlay] = useState<Side | null>(null);
  const floating = { left: width < 1070, right: width < 820 };
  const visible = (side: Side) => (floating[side] ? overlay === side : !hidden[side]);
  function toggle(side: Side) {
    if (floating[side]) setOverlay(overlay === side ? null : side);
    else hide((prev) => ({ ...prev, [side]: !prev[side] }));
  }
  useEffect(() => {
    function resize() {
      if (width !== window.innerWidth) {
        setWidth(window.innerWidth);
        setOverlay(null);
      }
    }
    function key(e: KeyboardEvent) {
      if (document.querySelector(".modal-backdrop,.side:not([hidden]) .focus-agent")) return;
      if (e.key === "Escape") setOverlay(null);
      if (
        (e.metaKey || e.ctrlKey) &&
        !e.altKey &&
        !e.shiftKey &&
        !(e.target as HTMLElement)?.matches("textarea,input,select,[contenteditable]")
      ) {
        const k = e.key.toLowerCase();
        if (k === "b" || k === "j") {
          e.preventDefault();
          toggle(k === "b" ? "left" : "right");
        }
      }
    }
    window.addEventListener("resize", resize);
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("resize", resize);
      window.removeEventListener("keydown", key);
    };
  }, [overlay, width]);
  useEffect(() => {
    if (!overlay) return;
    const pane = document.querySelector<HTMLElement>(".side.floating." + overlay);
    if (!pane) return;
    const trigger = document.querySelector<HTMLButtonElement>(
      ".panel-switches [aria-controls=panel-" + overlay + "]"
    );
    const covered = document.querySelectorAll<HTMLElement>(
      ".workspace>main,.workspace>.side:not(.floating)"
    );
    covered.forEach((el) => {
      el.inert = true;
    });
    pane.querySelector<HTMLElement>("button:not(:disabled)")?.focus({ preventScroll: true });
    return () => {
      covered.forEach((el) => {
        el.inert = false;
      });
      if (document.activeElement === document.body || pane.contains(document.activeElement))
        trigger?.focus({ preventScroll: true });
    };
  }, [overlay]);
  const docked = (side: Side) => !floating[side] && visible(side);
  const room = width - 440;
  const leftLimit = Math.min(420, room - (docked("right") ? 320 : 0));
  const left = Math.max(196, Math.min(sizes.left, leftLimit));
  const rightLimit = Math.min(760, room - (docked("left") ? left : 0));
  const right = Math.max(320, Math.min(sizes.right, rightLimit));
  const drag = useRef<{ x: number; size: number }>();
  function divider(side: Side) {
    if (!docked(side)) return null;
    const start = side === "left",
      current = start ? left : right,
      min = start ? 196 : 320,
      max = start ? leftLimit : rightLimit;
    const sign = start ? 1 : -1;
    function adjust(n: number) {
      const value = Math.round(Math.min(max, Math.max(min, n)));
      localStorage.setItem("df.width." + side, String(value));
      setSizes((prev) => ({ ...prev, [side]: value }));
    }
    return (
      <div
        className={"divider " + side}
        role="separator"
        tabIndex={0}
        aria-orientation="vertical"
        aria-label={start ? "Resize explorer" : "Resize investigation"}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={current}
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          drag.current = { x: e.clientX, size: current };
        }}
        onPointerMove={(e) => {
          if (drag.current && e.currentTarget.hasPointerCapture(e.pointerId))
            adjust(drag.current.size + sign * (e.clientX - drag.current.x));
        }}
        onLostPointerCapture={() => {
          drag.current = undefined;
        }}
        onDoubleClick={() => adjust(start ? 244 : 372)}
        onKeyDown={(e) => {
          if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
            e.preventDefault();
            adjust(current + sign * (e.key === "ArrowRight" ? 16 : -16));
          }
        }}
      />
    );
  }
  const controls = (
    <div className="panel-switches">
      <IconButton
        label="Toggle evidence explorer"
        aria-controls="panel-left"
        aria-pressed={visible("left")}
        onClick={() => toggle("left")}
      >
        <PanelLeft size={17} />
      </IconButton>
      <IconButton
        label="Toggle investigation"
        aria-controls="panel-right"
        aria-pressed={visible("right")}
        onClick={() => toggle("right")}
      >
        <PanelRight size={17} />
      </IconButton>
    </div>
  );
  function pane(side: Side, children: ReactNode) {
    return (
      <div
        id={"panel-" + side}
        hidden={!visible(side)}
        className={"side " + side + (floating[side] ? " floating" : "")}
        style={{ width: side === "left" ? left : right }}
      >
        {children}
        {divider(side)}
      </div>
    );
  }
  return {
    controls,
    pane,
    close: () => setOverlay(null),
    shade: overlay && (
      <button aria-label="Close panel" className="shade" onClick={() => setOverlay(null)} />
    ),
  };
}
