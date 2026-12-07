//! The account at a trader account's delegate address, and `stop_all`.
//!
//! Closing a policy ends one agent. `stop_all` ends every agent on a trader
//! account in one instruction, however many there are, by raising the trader
//! account's generation: see [`Delegate`]. Nothing it stops comes back by
//! itself. A policy works again only when its owner grants or renews it.
//!
//! The generation is kept at the delegate address itself. Phoenix records
//! that address as the trader account's `position_authority` and holds
//! nothing of its own about it: no time it was set, and no counter. The
//! address is this program's to sign for, so this program can keep an account
//! there, and Phoenix takes an authority whose address holds one.

use bytemuck::Zeroable;
use pinocchio::account_info::AccountInfo;
use pinocchio::instruction::Signer;
use pinocchio::program_error::ProgramError;
use pinocchio::pubkey::Pubkey;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::{ProgramResult, seeds};

use crate::ID;
use crate::error::GreenlightError;
use crate::state::{DELEGATE_SEED, Delegate};
use crate::system::create_pda_account;

/// The generation kept at a trader account's delegate address.
///
/// The caller has already checked that `delegate` is the address the policy
/// stores, or the one derived from the trader account. That pins the account:
/// there is one delegate address for each trader account, and only this
/// program can put an account there. What is left to check is that it has.
pub fn generation_of(delegate: &AccountInfo) -> Result<u64, ProgramError> {
    if !delegate.is_owned_by(&ID) {
        return Err(GreenlightError::InvalidDelegate.into());
    }
    let data = delegate.try_borrow_data()?;
    Ok(Delegate::from_bytes(&data)?.generation)
}

/// The same, creating the account at the delegate address first if nothing is
/// there yet. `delegate` is the trader account's delegate PDA and `bump` its
/// bump, both checked by the caller. `payer` is the trader account's
/// authority, also checked by the caller, and pays the rent.
pub fn generation_or_create(
    payer: &AccountInfo,
    trader_account: &Pubkey,
    delegate: &AccountInfo,
    bump: u8,
) -> Result<u64, ProgramError> {
    if !delegate.data_is_empty() {
        return generation_of(delegate);
    }

    let bump_seed = [bump];
    let signer_seeds = seeds!(DELEGATE_SEED, trader_account, &bump_seed);
    create_pda_account(payer, delegate, Delegate::LEN, &ID, Signer::from(&signer_seeds))?;

    let mut state = Delegate::zeroed();
    state.header = Delegate::HEADER;
    state.owner = *payer.key();
    state.trader_account = *trader_account;
    state.bump = bump;
    delegate
        .try_borrow_mut_data()?
        .copy_from_slice(bytemuck::bytes_of(&state));
    Ok(state.generation)
}

/// Accounts: `[owner (signer), delegate (writable)]`. No data.
///
/// Stops every agent on the trader account at once. Each policy stays where it
/// is, with its limits, and no order under it goes through until the owner
/// grants or renews it. Setting the trader account's position authority to
/// something else on Phoenix and back does not wake one.
pub fn stop_all(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [owner, delegate] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if !owner.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !delegate.is_owned_by(&ID) {
        return Err(GreenlightError::InvalidDelegate.into());
    }
    let mut data = delegate.try_borrow_mut_data()?;
    let state = Delegate::from_bytes_mut(&mut data)?;
    if &state.owner != owner.key() {
        return Err(GreenlightError::NotTraderAuthority.into());
    }
    state.generation = state
        .generation
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    state.stopped_at = Clock::get()?.unix_timestamp;
    Ok(())
}
