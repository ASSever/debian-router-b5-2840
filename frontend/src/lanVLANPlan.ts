export type Segment = {
  vid: number;
  role: "guest" | "iot";
  address: string;
  pool_start: string;
  pool_end: string;
};
export type Port = { name: string; pvid: number; tagged: number[] };
export type VLANPlan = { segments: Segment[]; ports: Port[] };

export function defaultSegment(vid: number, role: Segment["role"]): Segment {
  const subnet = 20 + vid;
  return {
    vid,
    role,
    address: `192.168.${subnet}.1/24`,
    pool_start: `192.168.${subnet}.100`,
    pool_end: `192.168.${subnet}.199`,
  };
}

export function newVLANPlan(members: string[]): VLANPlan {
  return {
    segments: [defaultSegment(10, "guest")],
    ports: members.map((name) => ({
      name,
      pvid: 1,
      tagged: [],
    })),
  };
}
