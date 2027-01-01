import { createContext, useContext } from "react";

import { apiFetch, type ApiRequest } from "./api";

export type Access =
  "checking" | "signed-out" | "must-change" | "signed-in" | "unavailable";

export type DeviceBinding = { zone: string; mac: string; addresses: string[] };
export type DeviceSelection = {
  deviceId?: string;
  isolated?: string;
  binding?: DeviceBinding;
};

type Auth = {
  deviceLinks: Map<string, DeviceSelection>;
  access: Access;
  busy: boolean;
  sessionKey: number;
  api: ApiRequest;
  refresh: () => void;
  signIn: (password: string) => Promise<void>;
  changePassword: (current: string, replacement: string) => Promise<void>;
  signOut: () => Promise<void>;
  sessionRevoked: () => void;
};

export const AuthContext = createContext<Auth | null>(null);

export function useAuth(): Auth {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error("AuthProvider is required");
  return auth;
}

export function useApi(): ApiRequest {
  return useContext(AuthContext)?.api ?? apiFetch;
}
