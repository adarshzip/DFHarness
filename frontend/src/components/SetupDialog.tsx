import { useLayoutEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { IconButton } from "./Workspace";

export function SetupDialog({
  title,
  subtitle,
  close,
  children,
  footer,
  closeLabel = "Close",
}: {
  title: string;
  subtitle?: string;
  close?: () => void;
  children: ReactNode;
  footer: ReactNode;
  closeLabel?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      className="modal-backdrop setup-dialog"
      ref={ref}
      aria-labelledby="setup-title"
      onCancel={(e) => {
        e.preventDefault();
        close?.();
      }}
    >
      <header>
        <div>
          <h2 id="setup-title">{title}</h2>
          {subtitle && <span className="muted">{subtitle}</span>}
        </div>
        <IconButton label={closeLabel} disabled={!close} onClick={close}>
          <X size={17} />
        </IconButton>
      </header>
      <div className="setup-body">{children}</div>
      <footer>{footer}</footer>
    </dialog>
  );
}
