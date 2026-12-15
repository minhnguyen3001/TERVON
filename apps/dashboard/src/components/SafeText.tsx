"use client";

import { useState } from "react";
import { safeText } from "@/lib/safeText";

/** Untrusted text as a plain React text node (see lib/safeText), cut at `max` characters
 * with a note and a button to show the rest. */
export default function SafeText({ value, max, multiline }: { value: string; max?: number; multiline?: boolean }) {
  const [full, setFull] = useState(false);
  const { text, truncated, length } = safeText(value, { max: full ? Infinity : max, multiline });
  if (!truncated) return text;
  return (
    <>
      {text}{" "}
      <span className="text-muted">(truncated, {length} characters)</span>{" "}
      <button type="button" onClick={() => setFull(true)} className="rounded text-accent underline">
        Show full value
      </button>
    </>
  );
}
