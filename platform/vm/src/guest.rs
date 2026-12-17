use lyquid::mem::{Guest, Slice, Wasm32, Wasm64};

/// Guest pointer-width abstraction used by VM memory and host-call marshalling.
pub trait VmGuest:
    Guest<Usize: wasmtime::WasmTy + Sync + 'static, Isize: wasmtime::WasmTy + Sync + 'static>
    + Clone
    + Send
    + Sized
    + Sync
    + 'static
{
    /// Zero value for the guest `usize` type.
    const USIZE_ZERO: Self::Usize;

    /// Convert a host `usize` into the guest `usize` representation.
    fn usize_from_host(value: usize) -> Self::Usize;
    /// Convert a guest `usize` into a host `usize`.
    fn usize_to_host(value: Self::Usize) -> usize;

    /// Add an offset using guest pointer-width wrapping semantics.
    fn usize_wrapping_add(value: Self::Usize, offset: Self::Usize) -> Self::Usize;
    /// Add a host-sized byte count using checked guest pointer-width semantics.
    fn usize_checked_add(value: Self::Usize, amount: usize) -> Option<Self::Usize>;
    /// Convert a guest stack pointer into a Wasmtime value.
    fn stack_pointer_value(ptr: Self::Usize) -> wasmtime::Val;

    /// Decode a guest `Slice` descriptor from host bytes.
    fn read_slice(bytes: &[u8]) -> Slice<Self>;
    /// Encode a guest `Slice` descriptor into host bytes.
    fn write_slice(slice: Slice<Self>, bytes: &mut [u8]);
}

macro_rules! impl_vm_guest {
    ($guest:ty) => {
        impl VmGuest for $guest {
            const USIZE_ZERO: Self::Usize = 0;

            #[inline(always)]
            fn usize_from_host(value: usize) -> Self::Usize {
                value as Self::Usize
            }

            #[inline(always)]
            fn usize_to_host(value: Self::Usize) -> usize {
                value as usize
            }

            #[inline(always)]
            fn usize_wrapping_add(value: Self::Usize, offset: Self::Usize) -> Self::Usize {
                value.wrapping_add(offset)
            }

            #[inline(always)]
            fn usize_checked_add(value: Self::Usize, amount: usize) -> Option<Self::Usize> {
                value.checked_add(amount as Self::Usize)
            }

            #[inline(always)]
            fn stack_pointer_value(ptr: Self::Usize) -> wasmtime::Val {
                (ptr as Self::Isize).into()
            }

            #[inline(always)]
            fn read_slice(bytes: &[u8]) -> Slice<Self> {
                let (base_bytes, rest) = bytes.split_at(Self::USIZE_SIZE);
                let (len_bytes, _) = rest.split_at(Self::USIZE_SIZE);
                Slice {
                    base: Self::Usize::from_le_bytes(base_bytes.try_into().expect("invalid guest usize byte length")),
                    len: Self::Usize::from_le_bytes(len_bytes.try_into().expect("invalid guest usize byte length")),
                }
            }

            #[inline(always)]
            fn write_slice(slice: Slice<Self>, bytes: &mut [u8]) {
                let (base_bytes, rest) = bytes.split_at_mut(Self::USIZE_SIZE);
                let (len_bytes, _) = rest.split_at_mut(Self::USIZE_SIZE);
                base_bytes.copy_from_slice(&slice.base.to_le_bytes());
                len_bytes.copy_from_slice(&slice.len.to_le_bytes());
            }
        }
    };
}

impl_vm_guest!(Wasm32);
impl_vm_guest!(Wasm64);
