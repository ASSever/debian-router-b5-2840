export type AddressField =
  "gateway" | "mask" | "pool_start" | "pool_end" | "advertised";
type Values = Record<Exclude<AddressField, "advertised">, string>;
type Issue = { field: AddressField; message: string };

function ipv4(value: string) {
  const parts = value.trim().split(".");
  if (
    parts.length !== 4 ||
    !parts.every(
      (part) => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255,
    )
  )
    return undefined;
  return parts.reduce((result, part) => result * 256 + Number(part), 0);
}
function dotted(value: number) {
  return [24, 16, 8, 0].map((bits) => (value >>> bits) & 255).join(".");
}
function prefixLength(mask: string) {
  const text = mask.trim();
  if (/^([1-9]|[12][0-9]|30)$/.test(text)) return Number(text);
  const value = ipv4(text);
  if (value === undefined) return undefined;
  const length = 32 - Math.log2(2 ** 32 - value);
  return Number.isInteger(length) && length >= 1 && length <= 30
    ? length
    : undefined;
}

export function planSubnet(
  input: Values,
  advertised?: string,
): { issue: Issue } | { subnet: string; size: number; address: string } {
  const prefix = prefixLength(input.mask);
  if (prefix === undefined)
    return {
      issue: {
        field: "mask",
        message: "Enter a prefix from 1 to 30 or a contiguous subnet mask.",
      },
    };
  const gateway = ipv4(input.gateway);
  if (gateway === undefined)
    return {
      issue: {
        field: "gateway",
        message: "Enter a usable IPv4 address and prefix.",
      },
    };
  const range = 2 ** (32 - prefix);
  const network = Math.floor(gateway / range) * range;
  const usable = (value: number) =>
    value > network &&
    value < network + range - 1 &&
    value >>> 24 !== 127 &&
    value >>> 16 !== 0xa9fe &&
    value >>> 28 !== 14;
  if (!usable(gateway))
    return {
      issue: {
        field: "gateway",
        message: "Enter a usable IPv4 address and prefix.",
      },
    };
  const start = ipv4(input.pool_start),
    end = ipv4(input.pool_end);
  if (start === undefined || !usable(start))
    return {
      issue: {
        field: "pool_start",
        message: "Start the pool at a usable address in this subnet.",
      },
    };
  if (end === undefined || !usable(end))
    return {
      issue: {
        field: "pool_end",
        message: "End the pool at a usable address in this subnet.",
      },
    };
  if (end < start)
    return {
      issue: {
        field: "pool_end",
        message: "The last address must not precede the first.",
      },
    };
  if (start <= gateway && gateway <= end)
    return {
      issue: {
        field: gateway === end ? "pool_end" : "pool_start",
        message: "The pool includes the router. Move the start or end address.",
      },
    };
  if (advertised?.trim()) {
    const address = ipv4(advertised);
    if (
      address === undefined ||
      !usable(address) ||
      (start <= address && address <= end)
    )
      return {
        issue: {
          field: "advertised",
          message: "Use a gateway in this subnet outside the DHCP pool.",
        },
      };
  }
  return {
    subnet: dotted(network) + "/" + prefix,
    size: end - start + 1,
    address: dotted(gateway) + "/" + prefix,
  };
}
