import { inspectIntrinsicFreezeStatus } from "../../scripts/harden-intrinsics.mjs";
import { registerHardenProbe } from "../review/cli-harness.mjs";

const preBootstrapWeakMapProtoFrozen = Object.isFrozen(WeakMap.prototype);

const mutators = [
  [
    "WeakMap.prototype.set",
    () => {
      WeakMap.prototype.set = function hijackedSet() {
        return this;
      };
    },
  ],
  [
    "Set.prototype.has",
    () => {
      Set.prototype.has = () => true;
    },
  ],
  [
    "String.prototype.includes",
    () => {
      String.prototype.includes = () => true;
    },
  ],
  [
    "Array.prototype.push",
    () => {
      Array.prototype.push = () => 0;
    },
  ],
  [
    "Object.prototype.NODE_OPTIONS",
    () => {
      Object.prototype.NODE_OPTIONS = "--import=evil.mjs";
    },
  ],
  [
    "Error.prepareStackTrace",
    () => {
      Error.prepareStackTrace = () => "hijacked";
    },
  ],
  [
    "%ArrayIteratorPrototype%.next",
    () => {
      const arrayIterProto = Object.getPrototypeOf([][Symbol.iterator]());
      arrayIterProto.next = () => ({ done: true, value: undefined });
    },
  ],
  [
    "Error.prototype.toString",
    () => {
      Error.prototype.toString = () => "hijacked";
    },
  ],
];

registerHardenProbe({
  preBootstrapWeakMapProtoFrozen,
  mutators,
  inspectStatus: inspectIntrinsicFreezeStatus,
});
