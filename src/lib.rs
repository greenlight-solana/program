//! Greenlight: a permission layer for trading agents on Phoenix.
//!
//! A trader delegates their Phoenix trader account's `position_authority` to
//! this program's delegate PDA. Agents hold no Phoenix key: they call
//! [`execute::execute_order`], which checks the agent's [`state::Policy`],
//! forwards the order to Phoenix signed by the delegate PDA, then reads margin
//! on-chain and reverts if the account is below the trader's floor.
//!
//! Instruction data is one tag byte ([`GreenlightInstruction`]) followed by a
//! fixed little-endian payload.

pub mod delegate;
pub mod error;
pub mod execute;
pub mod limit;
pub mod policy;
pub mod state;
mod system;

use pinocchio::account_info::AccountInfo;
use pinocchio::program_error::ProgramError;
use pinocchio::pubkey::Pubkey;
use pinocchio::{ProgramResult, entrypoint};

pinocchio_pubkey::declare_id!("GrEeNoD9qZvce32WPwEUGT5M8YSrn7pG5gKRcNCdMcJW");

// What Solana Explorer shows under the program's "Security" tab: where to
// report a bug, and where the source is. `source_release` is this crate's
// version. Only in the program itself, so that the library the tests link
// carries no copy of it.
#[cfg(target_os = "solana")]
solana_security_txt::security_txt! {
    name: "Greenlight",
    project_url: "https://www.greenlight.bot",
    contacts: "link:https://github.com/greenlight-solana/program/security/advisories/new",
    policy: "https://github.com/greenlight-solana/program/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/greenlight-solana/program",
    source_release: "0.1.0",
    auditors: "None"
}

/// Phoenix (Eternal) mainnet program id.
pub const PHOENIX_PROGRAM_ID: Pubkey =
    phoenix_rise::ix::constants::PROD_PHOENIX_PROGRAM_ID.to_bytes();
/// Hawkeye, Phoenix's read-only view program.
pub const HAWKEYE_PROGRAM_ID: Pubkey = phoenix_rise::ix::HAWKEYE_PROGRAM_ID.to_bytes();

/// Instruction tags: the first byte of instruction data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GreenlightInstruction {
    InitPolicy   = 0,
    UpdatePolicy = 1,
    ClosePolicy  = 2,
    ExecuteOrder = 3,
    StopAll      = 4,
    PlaceLimitOrder = 5,
    CancelOrders = 6,
}

entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (tag, data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match *tag {
        0 => policy::init_policy(accounts, data),
        1 => policy::update_policy(accounts, data),
        2 => policy::close_policy(accounts, data),
        3 => execute::execute_order(accounts, data),
        4 => delegate::stop_all(accounts, data),
        5 => limit::place_limit_order(accounts, data),
        6 => limit::cancel_orders(accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
