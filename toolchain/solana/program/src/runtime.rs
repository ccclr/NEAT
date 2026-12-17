//! Minimal runtime access without native SDK serialization dependencies.
use solana_program_error::ProgramError;
use solana_rent::Rent;

pub fn get_stack_height() -> usize {
    #[cfg(target_os = "solana")]
    // SAFETY: this syscall has no pointer arguments.
    unsafe {
        solana_instruction::syscalls::sol_get_stack_height() as usize
    }
    #[cfg(not(target_os = "solana"))]
    {
        solana_sysvar::program_stubs::sol_get_stack_height() as usize
    }
}

pub fn rent() -> Result<Rent, ProgramError> {
    #[cfg(target_os = "solana")]
    {
        let mut rent = Rent::default();
        // SAFETY: the SDK's Rent has the runtime's C layout; the pointer references a
        // live, correctly aligned value with sufficient writable storage for the syscall.
        let result =
            unsafe { solana_define_syscall::definitions::sol_get_rent_sysvar((&mut rent as *mut Rent).cast()) };
        if result == 0 { Ok(rent) } else { Err(result.into()) }
    }
    #[cfg(not(target_os = "solana"))]
    {
        Err(ProgramError::UnsupportedSysvar)
    }
}
