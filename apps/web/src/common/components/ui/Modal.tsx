import React, { useEffect } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "../../lib/utils";
import { Heading } from "./Heading";

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title?: string;
  description?: string;
  children: React.ReactNode;
  maxWidth?: "sm" | "md" | "lg" | "xl" | "2xl" | "4xl";
  zIndexClass?: string;
}

export const Modal: React.FC<ModalProps> = ({
  isOpen,
  onClose,
  title,
  description,
  children,
  maxWidth = "lg",
  zIndexClass = "z-50",
}) => {
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    if (isOpen) {
      document.body.style.overflow = "hidden";
      window.addEventListener("keydown", handleKeyDown);
    }
    return () => {
      document.body.style.overflow = "unset";
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const maxWidthStyles = {
    sm: "max-w-sm",
    md: "max-w-md",
    lg: "max-w-lg",
    xl: "max-w-xl",
    "2xl": "max-w-2xl",
    "4xl": "max-w-4xl",
  }[maxWidth];

  return createPortal(
    <div
      className={cn(
        "fixed inset-0 flex items-center justify-center p-4",
        zIndexClass,
      )}
    >
      <div
        className="fixed inset-0 bg-overlay backdrop-blur-sm transition-opacity"
        onClick={onClose}
      />

      <div
        className={cn(
          "relative w-full max-h-[90vh] bg-elevated border border-border-subtle rounded-[28px] shadow-2xl overflow-hidden flex flex-col z-10",
          maxWidthStyles,
        )}
      >
        {(title || description) && (
          <div className="flex items-start justify-between px-6 pt-6 pb-3 shrink-0">
            <div className="min-w-0 pr-4">
              {title && <Heading level={3}>{title}</Heading>}
              {description && (
                <p className="text-xs text-content-muted mt-1">{description}</p>
              )}
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close modal"
              className="text-content-muted hover:text-content-primary p-1.5 rounded-full hover:bg-surface-hover transition-colors cursor-pointer shrink-0"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        )}

        <div
          className={cn(
            "overflow-y-auto flex-1 min-h-0",
            title || description ? "px-6 pb-6 pt-3" : "p-6",
          )}
        >
          {children}
        </div>
      </div>
    </div>,
    document.body,
  );
};
