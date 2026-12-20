export const wanStatusRefreshMs = 30_000;
export const wanStatusStaleMs = 3 * wanStatusRefreshMs;

export const internetStates = {
  up: "Internet up",
  down: "Internet down",
  unknown: "Internet status unknown",
};

export type InternetState = keyof typeof internetStates;
export type InternetCheck = {
  status: InternetState;
  checkedAt: Date;
  publicIPv4?: string;
};
