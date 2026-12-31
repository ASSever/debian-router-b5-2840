import { createContext } from "react";

// undefined is classic. A null host uses the compact modal inspector.
export const InspectorHost = createContext<HTMLDivElement | null | undefined>(
  undefined,
);
