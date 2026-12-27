import { useState, type ComponentPropsWithoutRef } from "react";
import { useUnsaved } from "./drafts";

// Compare in place. Never copy passwords, file names or credentials into the guard.
function changed(form: HTMLFormElement) {
  return Array.from(form.elements).some((field) => {
    if (field instanceof HTMLSelectElement) {
      const initial = Array.from(field.options).findIndex(
        (option) => option.defaultSelected,
      );
      return field.selectedIndex !== Math.max(0, initial);
    }
    if (field instanceof HTMLTextAreaElement)
      return field.value.trim() !== field.defaultValue.trim();
    if (!(field instanceof HTMLInputElement) || field.type === "hidden")
      return false;
    if (field.type === "radio" || field.type === "checkbox")
      return field.checked !== field.defaultChecked;
    if (field.type === "password" || field.type === "file")
      return field.value.length > 0;
    return field.value.trim() !== field.defaultValue.trim();
  });
}

export default function DraftForm(props: ComponentPropsWithoutRef<"form">) {
  const [dirty, setDirty] = useState(false);
  useUnsaved(dirty);
  return (
    <form
      {...props}
      onChangeCapture={(e) => {
        setDirty(changed(e.currentTarget));
        props.onChangeCapture?.(e);
      }}
      onReset={(e) => {
        setDirty(false);
        props.onReset?.(e);
      }}
    />
  );
}
