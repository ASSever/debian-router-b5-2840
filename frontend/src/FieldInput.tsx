import { useId, useState, type ComponentPropsWithoutRef } from "react";
import { useLocale } from "./locale";

// Keep native constraint validation. Reserve the line before submission so an
// error cannot move a neighbouring action into the original tap location.
type Props = ComponentPropsWithoutRef<"input"> & {
  onIssue?: (message: string) => void;
};

export default function FieldInput({ onIssue, ...props }: Props) {
  const { t } = useLocale();
  const [message, setMessage] = useState("");
  const id = useId();
  return (
    <>
      <input
        {...props}
        aria-invalid={message ? true : props["aria-invalid"]}
        aria-describedby={
          [props["aria-describedby"], message && id]
            .filter(Boolean)
            .join(" ") || undefined
        }
        onInvalid={(event) => {
          props.onInvalid?.(event);
          if (event.defaultPrevented) return;
          event.preventDefault();
          const input = event.currentTarget;
          const { valueMissing, rangeOverflow, rangeUnderflow } =
            input.validity;
          const issue = valueMissing
            ? "Required field"
            : rangeOverflow || rangeUnderflow
              ? "Outside limits"
              : "Check format";
          setMessage(issue);
          onIssue?.(issue);
          const first = input.form?.querySelector(
            "input:invalid,select:invalid,textarea:invalid",
          );
          if (!first || first === input) input.focus();
        }}
        onChange={(event) => {
          setMessage("");
          props.onChange?.(event);
        }}
      />
      <span className="field-note" id={id} aria-live="polite">
        {message && t(message)}
      </span>
    </>
  );
}
