//! Minimal System Program CPIs, hand-rolled to avoid an extra dependency.

use pinocchio::ProgramResult;
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::invoke_signed;
use pinocchio::instruction::{AccountMeta, Instruction, Signer};
use pinocchio::pubkey::Pubkey;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::rent::Rent;

pub const SYSTEM_PROGRAM_ID: Pubkey = [0u8; 32];

const CREATE_ACCOUNT: u32 = 0;
const ASSIGN: u32 = 1;
const TRANSFER: u32 = 2;
const ALLOCATE: u32 = 8;

/// Move lamports from a wallet that signed the transaction to another account.
pub fn transfer(from: &AccountInfo, to: &AccountInfo, lamports: u64) -> ProgramResult {
    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&TRANSFER.to_le_bytes());
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    let metas = [
        AccountMeta::writable_signer(from.key()),
        AccountMeta::writable(to.key()),
    ];
    invoke_signed(
        &Instruction {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &metas,
            data: &data,
        },
        &[from, to],
        &[],
    )
}

/// Create a rent-exempt PDA account owned by `owner`.
///
/// Falls back to transfer + allocate + assign when the address already holds
/// lamports, so nobody can block a policy by pre-funding its address.
pub fn create_pda_account(
    payer: &AccountInfo,
    new_account: &AccountInfo,
    space: usize,
    owner: &Pubkey,
    signer: Signer,
) -> ProgramResult {
    let rent_minimum = Rent::get()?.minimum_balance(space);
    let signers = [signer];

    if new_account.lamports() == 0 {
        let mut data = [0u8; 52];
        data[0..4].copy_from_slice(&CREATE_ACCOUNT.to_le_bytes());
        data[4..12].copy_from_slice(&rent_minimum.to_le_bytes());
        data[12..20].copy_from_slice(&(space as u64).to_le_bytes());
        data[20..52].copy_from_slice(owner);
        let metas = [
            AccountMeta::writable_signer(payer.key()),
            AccountMeta::writable_signer(new_account.key()),
        ];
        return invoke_signed(
            &Instruction {
                program_id: &SYSTEM_PROGRAM_ID,
                accounts: &metas,
                data: &data,
            },
            &[payer, new_account],
            &signers,
        );
    }

    let shortfall = rent_minimum.saturating_sub(new_account.lamports());
    if shortfall > 0 {
        let mut data = [0u8; 12];
        data[0..4].copy_from_slice(&TRANSFER.to_le_bytes());
        data[4..12].copy_from_slice(&shortfall.to_le_bytes());
        let metas = [
            AccountMeta::writable_signer(payer.key()),
            AccountMeta::writable(new_account.key()),
        ];
        invoke_signed(
            &Instruction {
                program_id: &SYSTEM_PROGRAM_ID,
                accounts: &metas,
                data: &data,
            },
            &[payer, new_account],
            &[],
        )?;
    }

    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&ALLOCATE.to_le_bytes());
    data[4..12].copy_from_slice(&(space as u64).to_le_bytes());
    let metas = [AccountMeta::writable_signer(new_account.key())];
    invoke_signed(
        &Instruction {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &metas,
            data: &data,
        },
        &[new_account],
        &signers,
    )?;

    let mut data = [0u8; 36];
    data[0..4].copy_from_slice(&ASSIGN.to_le_bytes());
    data[4..36].copy_from_slice(owner);
    invoke_signed(
        &Instruction {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &metas,
            data: &data,
        },
        &[new_account],
        &signers,
    )
}
