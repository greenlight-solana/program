//! `init_policy`, `update_policy` and `close_policy`. All three are signed by
//! the owner, who must be the `authority` of the Phoenix trader account.

use bytemuck::Zeroable;
use phoenix_rise::accounts::trader::TraderHeader;
use pinocchio::account_info::AccountInfo;
use pinocchio::instruction::Signer;
use pinocchio::program_error::ProgramError;
use pinocchio::pubkey::{Pubkey, find_program_address};
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{ProgramResult, seeds};

use crate::delegate::{generation_of, generation_or_create};
use crate::error::GreenlightError;
use crate::state::{
    DELEGATE_SEED, MAX_ASSET_LIMITS, MAX_RESTING_ORDERS, POLICY_SEED, Policy, PolicyParams,
    RestingOrder, resting,
};
use crate::system::{SYSTEM_PROGRAM_ID, create_pda_account, transfer};
use crate::{ID, PHOENIX_PROGRAM_ID};

const PARAMS_LEN: usize = core::mem::size_of::<PolicyParams>();

fn read_params(data: &[u8]) -> Result<PolicyParams, ProgramError> {
    if data.len() != PARAMS_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let params: PolicyParams = bytemuck::pod_read_unaligned(data);
    validate_params(&params)?;
    Ok(params)
}

fn validate_params(params: &PolicyParams) -> ProgramResult {
    let used = params.limit_count as usize;
    let resting_orders = params.max_resting_orders as usize;
    let valid = used <= MAX_ASSET_LIMITS
        && params.reduce_only <= 1
        && params._padding == 0
        && params._padding2 == [0; 2]
        && resting_orders <= MAX_RESTING_ORDERS
        // An agent that may leave orders resting needs a time they may wait.
        // One that may not has none.
        && (resting_orders == 0) == (params.max_order_minutes == 0)
        && params.expires_at > Clock::get()?.unix_timestamp
        // No market may appear twice.
        && (0..used).all(|i| {
            params.limits[i]._padding == [0; 4]
                && (0..i).all(|j| params.limits[j].asset_id != params.limits[i].asset_id)
        });
    if !valid {
        return Err(GreenlightError::InvalidPolicyParams.into());
    }
    Ok(())
}

/// Check that a policy account is ours and that `owner` signed and is the
/// owner it records.
fn check_owned_policy(owner: &AccountInfo, policy: &AccountInfo) -> ProgramResult {
    if !owner.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !policy.is_owned_by(&ID) {
        return Err(GreenlightError::InvalidPolicyAccount.into());
    }
    let data = policy.try_borrow_data()?;
    // By its type and its version, not by its size.
    let state = Policy::from_bytes(&data)?;
    if &state.owner != owner.key() {
        return Err(GreenlightError::NotPolicyOwner.into());
    }
    Ok(())
}

/// Accounts: `[owner (signer, writable), trader_account, policy (writable),
/// delegate (writable), system_program]`. Data: `agent: [u8; 32]` then
/// [`PolicyParams`].
///
/// The trader account's first policy also creates the account at its delegate
/// address. Every policy starts in the trader account's generation as it is
/// now.
///
/// The account is made as long as the agent's resting orders need: see
/// [`Policy::account_len`]. The owner pays the rent for all of it here, so no
/// order the agent places later has to.
pub fn init_policy(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [owner, trader_account, policy, delegate_account, system_program] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 32 + PARAMS_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (agent, params) = data.split_at(32);
    let agent: Pubkey = agent.try_into().unwrap();
    let params = read_params(params)?;

    if !owner.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    // Only the Phoenix `authority` of the trader account may create policies
    // for it. Without this, anyone could attach their own agent to an account
    // that has delegated to this program.
    if !trader_account.is_owned_by(&PHOENIX_PROGRAM_ID) {
        return Err(GreenlightError::InvalidTraderAccount.into());
    }
    {
        let trader_data = trader_account.try_borrow_data()?;
        let header = TraderHeader::try_from_account_bytes(&trader_data)
            .map_err(|_| GreenlightError::InvalidTraderAccount)?;
        if header.authority() != owner.key() {
            return Err(GreenlightError::NotTraderAuthority.into());
        }
    }

    let (policy_address, bump) = find_program_address(
        &[POLICY_SEED, trader_account.key(), &agent],
        &ID,
    );
    if policy.key() != &policy_address {
        return Err(ProgramError::InvalidSeeds);
    }
    if !policy.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let (delegate, delegate_bump) =
        find_program_address(&[DELEGATE_SEED, trader_account.key()], &ID);
    if delegate_account.key() != &delegate {
        return Err(ProgramError::InvalidSeeds);
    }
    let generation =
        generation_or_create(owner, trader_account.key(), delegate_account, delegate_bump)?;

    let bump_seed = [bump];
    let signer_seeds = seeds!(POLICY_SEED, trader_account.key(), &agent, &bump_seed);
    create_pda_account(
        owner,
        policy,
        Policy::account_len(params.max_resting_orders),
        &ID,
        Signer::from(&signer_seeds),
    )?;

    let mut state = Policy::zeroed();
    state.header = Policy::HEADER;
    state.owner = *owner.key();
    state.trader_account = *trader_account.key();
    state.agent = agent;
    state.delegate = delegate;
    state.bump = bump;
    state.delegate_bump = delegate_bump;
    state.generation = generation;
    state.max_resting_orders = params.max_resting_orders;
    state.apply(&params);
    // The list of resting orders after it starts out empty, which is zeroes.
    policy.try_borrow_mut_data()?[..Policy::LEN].copy_from_slice(bytemuck::bytes_of(&state));
    Ok(())
}

/// Accounts: `[owner (signer, writable), policy (writable), delegate,
/// system_program]`. Data: [`PolicyParams`]. The agent and the trader account
/// are part of the policy address and cannot change; close and re-create
/// instead.
///
/// The last account, and the owner being writable, are needed only when the
/// policy's length changes. An update that leaves it alone works with
/// `[owner (signer), policy (writable), delegate]`, which is how this
/// instruction was called before limit orders. So a client from then keeps
/// working against this program.
///
/// An update is the owner granting again, so the policy moves to the trader
/// account's generation as it is now. That is how one agent is let back in
/// after every agent was stopped.
///
/// It also makes the account longer or shorter when the number of orders the
/// agent may leave resting changes. The owner pays the rent a longer account
/// needs and is given back what a shorter one frees. An order still resting is
/// never dropped from the list to make it shorter: the update is refused with
/// `RestingOrdersRemain` until it is cancelled or has run out.
pub fn update_policy(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [owner, policy, delegate, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let params = read_params(data)?;
    check_owned_policy(owner, policy)?;

    // What is resting now and could still fill, moved to the front of the list.
    let mut kept = [RestingOrder::zeroed(); MAX_RESTING_ORDERS];
    let mut live = 0;
    {
        let data = policy.try_borrow_data()?;
        let (state, list) = Policy::split(&data)?;
        // The policy stores its trader account's delegate address, so a compare finds the right account.
        if &state.delegate != delegate.key() {
            return Err(GreenlightError::InvalidDelegate.into());
        }
        let slot = Clock::get()?.slot;
        for order in resting::iter(list).filter(|order| order.is_live(slot)) {
            kept[live] = order;
            live += 1;
        }
    }
    if live > params.max_resting_orders as usize {
        return Err(GreenlightError::RestingOrdersRemain.into());
    }
    let generation = generation_of(delegate)?;

    // Size the account for the list it is to hold, and settle its rent with the owner.
    // Only when its length changes: an update that leaves it alone moves no lamports.
    let new_len = Policy::account_len(params.max_resting_orders);
    if new_len != policy.data_len() {
        policy.resize(new_len)?;
        let rent = Rent::get()?.minimum_balance(new_len);
        let held = policy.lamports();
        if held < rent {
            let [system_program] = rest else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            if system_program.key() != &SYSTEM_PROGRAM_ID {
                return Err(ProgramError::IncorrectProgramId);
            }
            transfer(owner, policy, rent - held)?;
        } else if held > rent {
            *policy.try_borrow_mut_lamports()? -= held - rent;
            *owner.try_borrow_mut_lamports()? += held - rent;
        }
    }

    let mut data = policy.try_borrow_mut_data()?;
    // The length is checked against this field, so it is written before anything is read back.
    data[Policy::MAX_RESTING_ORDERS_OFFSET] = params.max_resting_orders;
    let (state, list) = Policy::split_mut(&mut data)?;
    state.generation = generation;
    state.apply(&params);
    list.fill(0);
    for (index, order) in kept[..live].iter().enumerate() {
        resting::set(list, index, order);
    }
    Ok(())
}

/// Accounts: `[owner (signer, writable), policy (writable)]`. No data.
/// Returns the rent to the owner. The agent loses access at once, whether or
/// not the trader account is still delegated to this program.
///
/// A policy whose agent still has orders resting on the book is not closed:
/// that would leave orders nobody answers for. It is refused with
/// `RestingOrdersRemain` until they are cancelled, which the owner can do
/// with `cancel_orders` in the same transaction, or have run out.
pub fn close_policy(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [owner, policy] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    check_owned_policy(owner, policy)?;
    {
        let mut data = policy.try_borrow_mut_data()?;
        let (_, list) = Policy::split(&data)?;
        if resting::live(list, Clock::get()?.slot) > 0 {
            return Err(GreenlightError::RestingOrdersRemain.into());
        }
        // Wipe the account, header included, so the bytes can never be read
        // as a live policy: an account type of zero is no account at all.
        data.fill(0);
    }

    *owner.try_borrow_mut_lamports()? += policy.lamports();
    *policy.try_borrow_mut_lamports()? = 0;
    policy.close()
}
