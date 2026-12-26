import React from "react";
import { cn } from "../lib/utils";

interface LogoProps {
  className?: string;
  size?: number;
  showText?: boolean;
  hideTextOnMobile?: boolean;
  compactOnMobile?: boolean;
}

export const Logo: React.FC<LogoProps> = ({
  className,
  size = 30,
  showText = false,
  hideTextOnMobile = false,
  compactOnMobile = false,
}) => {
  return (
    <div
      className={cn(
        "inline-flex items-center select-none",
        compactOnMobile ? "gap-2 sm:gap-2.5" : "gap-2.5",
        className,
      )}
    >
      <img
        src="/android-chrome-192x192.png"
        alt="PrivateMCP Logo"
        width={size}
        height={size}
        style={{ width: size, height: size }}
        className="shrink-0 object-contain"
        draggable={false}
      />

      {showText && (
        <span
          className={cn(
            "font-bold tracking-tight text-content-primary font-sans",
            compactOnMobile ? "text-base sm:text-lg" : "text-lg",
            hideTextOnMobile
              ? "hidden sm:inline"
              : compactOnMobile
                ? "hidden min-[360px]:inline"
                : "",
          )}
        >
          PrivateMCP
        </span>
      )}
    </div>
  );
};
