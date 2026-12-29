// Blood's exported slices take (pointer, length) pairs, in bytes.
// All calls are synchronous and allocations stay within one invocation.
// Never retain a view across a call that could grow WebAssembly.Memory.
// Cloudflare supplies a WebAssembly.Module. Pages supplies a function that
// returns Binaryen's precompiled exports under the site's script policy.
export function bridge(source) {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let instance;

  function invoke(name, inputs, capacity = 0) {
    if (!instance) {
      const exports = typeof source === "function" ? source() : new WebAssembly.Instance(source).exports;
      exports.__wasm_call_ctors();
      instance = exports;
    }
    const wasm = instance;
    const allocations = [];
    const alloc = (size) => {
      const length = Math.max(1, size);
      const ptr = wasm.blood_alloc(length, 16) >>> 0;
      if (!ptr) throw new Error("WebAssembly allocation failed");
      allocations.push([ptr, length]);
      return ptr;
    };
    try {
      const args = [];
      for (const input of inputs) {
        if (typeof input === "number") {
          if (!Number.isInteger(input) || input < 0 || input > 0xffffffff) throw new RangeError("Expected u32");
          args.push(input);
          continue;
        }
        const temporary = typeof input === "string";
        const bytes = temporary ? encoder.encode(input) : input;
        try {
          const ptr = alloc(bytes.byteLength);
          new Uint8Array(wasm.memory.buffer, ptr, bytes.byteLength).set(bytes);
          args.push(ptr, bytes.byteLength);
        } finally {
          if (temporary) bytes.fill(0);
        }
      }
      if (!capacity) return wasm[name](...args);
      const ptr = alloc(capacity);
      const length = wasm[name](...args, ptr, capacity);
      if (length < 0 || length > capacity) throw new Error("Invalid WebAssembly response");
      return decoder.decode(new Uint8Array(wasm.memory.buffer, ptr, length));
    } catch (error) {
      // Discard an instance that trapped. Its allocator may be inconsistent.
      instance = undefined;
      throw error;
    } finally {
      for (const [ptr, length] of allocations.reverse()) {
        new Uint8Array(wasm.memory.buffer, ptr, length).fill(0);
        if (instance) wasm.blood_free(ptr, length);
      }
    }
  }
  return {
    call: invoke,
    json: (name, ...inputs) => JSON.parse(invoke(name, inputs, 65536)),
  };
}
