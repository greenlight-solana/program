//! `place_limit_order` and `cancel_orders`: an agent's orders that wait on
//! Phoenix's book.
//!
//! An order that rests fills later, in somebody else's transaction, where this
//! program is not there to check anything. So everything is settled when the
//! order is placed:
//!
//! - **The owner has to allow it.** A policy says how many orders its agent
//!   may leave resting at once. Zero, which is every policy from before limit
//!   orders, means none.
//! - **Every resting order has a last valid slot,** set here and not by the
//!   agent: the policy's expiry or the longest the policy lets an order wait,
//!   whichever comes first. Phoenix does not fill an order after that slot.
//! - **The position cap is checked for the worst case:** the position, plus
//!   everything the agent has resting on that side. The policy keeps a list of
//!   what its agent has resting for this: see [`RestingOrder`].
//! - **The margin floors are checked as for a market order.** Phoenix sets
//!   margin aside for a resting order when it is placed, so the read taken
//!   here already counts it.
//!
//! What cannot be checked is the moment of the fill itself. An order placed
//! while the account was above its floor can fill after it has sunk below.
//! The last valid slot bounds how long that can go on.

use bytemuck::{Pod, Zeroable};
use phoenix_rise::ix;
use phoenix_rise::ix::types::{CancelId, OrderFlags, SelfTradeBehavior, Side};
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::get_return_data;
use pinocchio::instruction::Signer;
use pinocchio::log::sol_log_data;
use pinocchio::program_error::ProgramError;
use pinocchio::{ProgramResult, seeds};

use crate::error::GreenlightError;
use crate::execute::{
    Allowed, MAX_CPI_ACCOUNTS, OrderAccounts, check_floors, check_policy, check_position,
    read_asset_id, read_position_base_lots, resting_exposure,
};
use crate::state::{DELEGATE_SEED, MAX_RESTING_ORDERS, Policy, RestingOrder, resting};
use crate::{ID, PHOENIX_PROGRAM_ID};

/// First eight bytes of the `Program data:` log line written for a limit order.
pub const LIMIT_ORDER_EVENT_DISCRIMINATOR: [u8; 8] = *b"grnlt:l1";

/// Phoenix counts an order's life in slots, and a policy counts in seconds.
/// A slot is taken to last 0.4 seconds when the longest an order may wait is
/// turned into slots, which is what the network aims for.
const WAIT_SLOTS_PER_SECOND: (u64, u64) = (5, 2);

/// It is taken to last 0.8 seconds when the time left on the policy is. An
/// order must not outlive its policy, and slots are never that slow for long,
/// so in practice the order runs out well before the policy does.
const EXPIRY_SLOTS_PER_SECOND: (u64, u64) = (5, 4);

/// Instruction data of `place_limit_order`, after the one-byte tag.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct PlaceLimitOrderArgs {
    /// Order size in base lots.
    pub num_base_lots: u64,
    /// The limit price in ticks: the most a buy pays, the least a sell takes.
    pub price_in_ticks: u64,
    /// Client order id, little-endian u128.
    pub client_order_id: [u8; 16],
    /// How long what rests may wait, in seconds. 0 asks for the longest the
    /// policy allows, and more than that is cut down to it.
    pub lifetime_seconds: u32,
    /// 0 = bid (buy), 1 = ask (sell).
    pub side: u8,
    /// 1 asks Phoenix to treat the order as reduce-only.
    pub reduce_only: u8,
    /// Number of `global_trader_index` accounts in the tail.
    pub global_trader_index_count: u8,
    /// Number of `active_trader_buffer` accounts after those.
    pub active_trader_buffer_count: u8,
}

/// The limit order event, logged as one base64 `Program data:` line.
///
/// Like the order event, it is written before the checks that follow the
/// order, so a transaction they fail still says what the order would have
/// done. It says what filled at once and what was left resting. It cannot say
/// what became of the resting part: that happens later, without this program.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct LimitOrderEvent {
    pub discriminator: [u8; 8],
    pub policy: [u8; 32],
    pub client_order_id: [u8; 16],
    pub side: u8,
    pub reduce_only: u8,
    pub _padding: [u8; 2],
    /// Phoenix perp asset id of the order's market.
    pub asset_id: u32,
    /// The limit price in ticks, which is also the first half of Phoenix's id
    /// for what rests.
    pub price_in_ticks: u64,
    /// What filled at once: Phoenix's matching-engine response.
    pub num_quote_lots_in: u64,
    pub num_base_lots_in: u64,
    pub num_quote_lots_out: u64,
    pub num_base_lots_out: u64,
    /// What was left resting, in base lots. Zero when all of it filled.
    pub num_base_lots_posted: u64,
    /// The second half of Phoenix's id for what rests. Zero when nothing does.
    pub order_sequence_number: u64,
    /// The last slot Phoenix may fill what rests in.
    pub last_valid_slot: u64,
    /// The trader account's position in this market after the order, in base
    /// lots. Negative is short.
    pub position_base_lots: i64,
    /// Hawkeye margin read taken after the order.
    pub collateral_quote_lots: i64,
    pub effective_collateral_quote_lots: i64,
    pub free_collateral_quote_lots: i64,
    pub maintenance_margin_quote_lots: u64,
}

const _: () = assert!(core::mem::size_of::<PlaceLimitOrderArgs>() == 40);
const _: () = assert!(core::mem::size_of::<LimitOrderEvent>() == 168);

/// The last slot an order placed now may be filled in.
fn last_valid_slot(allowed: &Allowed, asked_seconds: u32) -> u64 {
    let longest = u64::from(allowed.state.max_order_minutes) * 60;
    let wait = match u64::from(asked_seconds) {
        0 => longest,
        asked => asked.min(longest),
    };
    // The policy has not expired, so there is at least a second left.
    let left = (allowed.state.expires_at - allowed.unix_timestamp).max(0) as u64;
    let slots = (wait.saturating_mul(WAIT_SLOTS_PER_SECOND.0) / WAIT_SLOTS_PER_SECOND.1)
        .min(left.saturating_mul(EXPIRY_SLOTS_PER_SECOND.0) / EXPIRY_SLOTS_PER_SECOND.1)
        .max(1);
    allowed.slot.saturating_add(slots)
}

/// Place a limit order through an agent's policy. Accounts: see
/// [`OrderAccounts`], with the policy writable. Data: [`PlaceLimitOrderArgs`].
///
/// What crosses the book fills at once, as a market order with a worst price
/// would. What is left rests, with a last valid slot, and is recorded in the
/// policy.
pub fn place_limit_order(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != core::mem::size_of::<PlaceLimitOrderArgs>() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let args: PlaceLimitOrderArgs = bytemuck::pod_read_unaligned(data);
    let accounts = OrderAccounts::split(
        accounts,
        args.global_trader_index_count,
        args.active_trader_buffer_count,
    )?;

    // --- Policy checks -----------------------------------------------------
    let allowed = check_policy(&accounts)?;
    let Allowed {
        state,
        asset_id,
        max_order_base_lots,
        max_position_base_lots,
        slot,
        ..
    } = allowed;

    if args.reduce_only > 1 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let side = match args.side {
        0 => Side::Bid,
        1 => Side::Ask,
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    // A limit order with no price is no limit order.
    if args.price_in_ticks == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let reduce_only = state.reduce_only == 1 || args.reduce_only == 1;

    if state.max_resting_orders == 0 {
        return Err(GreenlightError::RestingOrdersNotAllowed.into());
    }
    if args.num_base_lots == 0 {
        return Err(GreenlightError::OrderSizeZero.into());
    }
    if args.num_base_lots > max_order_base_lots {
        return Err(GreenlightError::OrderTooLarge.into());
    }
    // Room in the list is found before the order is sent, and filled in after,
    // once Phoenix has said what rests and under which id.
    let entry = {
        let policy_data = accounts.policy.try_borrow_data()?;
        let (_, list) = Policy::split(&policy_data)?;
        resting::free_entry(list, slot).ok_or(GreenlightError::TooManyRestingOrders)?
    };
    let last_valid_slot = last_valid_slot(&allowed, args.lifetime_seconds);

    // --- Order, signed by the delegate PDA -----------------------------------
    let place_order = ix::cpi::phoenix::PlaceLimitOrder {
        phoenix_program: accounts.phoenix_program,
        log_authority: accounts.log_authority,
        global_config: accounts.global_config,
        trader: accounts.delegate,
        trader_account: accounts.trader_account,
        perp_asset_map: accounts.perp_asset_map,
        global_trader_index: accounts.global_trader_index,
        active_trader_buffer: accounts.active_trader_buffer,
        orderbook: accounts.orderbook,
        spline_collection: accounts.spline_collection,
    };
    let bump = [state.delegate_bump];
    let delegate_seeds = seeds!(DELEGATE_SEED, accounts.trader_account.key(), &bump);
    let mut scratch = ix::cpi::CpiScratch::<
        MAX_CPI_ACCOUNTS,
        { ix::cpi::phoenix::PlaceLimitOrder::MAX_DATA_LEN },
    >::new(accounts.phoenix_program);
    place_order.invoke_signed(
        ix::cpi::phoenix::PlaceLimitOrderArgs {
            side,
            price_in_ticks: args.price_in_ticks,
            num_base_lots: args.num_base_lots,
            self_trade_behavior: SelfTradeBehavior::CancelProvide,
            match_limit: None,
            client_order_id: u128::from_le_bytes(args.client_order_id),
            last_valid_slot: Some(last_valid_slot),
            order_flags: if reduce_only {
                OrderFlags::ReduceOnly
            } else {
                OrderFlags::None
            },
            cancel_existing: false,
        },
        &[Signer::from(&delegate_seeds)],
        &mut scratch,
    )?;

    // Return data is overwritten by the next CPI, so read it now: what filled
    // at once, what rests, and Phoenix's id for what rests.
    let placed = get_return_data()
        .filter(|data| data.program_id() == &PHOENIX_PROGRAM_ID)
        .and_then(|data| {
            ix::return_data::decode_matching_engine_cpi_response(data.as_slice()).ok()
        })
        .unwrap_or_default();
    let rests = placed.order_id().filter(|_| placed.num_base_lots_posted > 0);
    if let Some(id) = rests {
        let mut policy_data = accounts.policy.try_borrow_mut_data()?;
        let (_, list) = Policy::split_mut(&mut policy_data)?;
        resting::set(
            list,
            entry,
            &RestingOrder {
                price_in_ticks: id.price_in_ticks,
                order_sequence_number: id.order_sequence_number,
                num_base_lots: placed.num_base_lots_posted,
                last_valid_slot,
                asset_id,
                side: args.side,
                reduce_only: reduce_only as u8,
                _padding: [0; 2],
            },
        );
    }

    // --- Margin read, after the order ------------------------------------------
    let margin = accounts.view_margin()?;
    let position_base_lots = read_position_base_lots(accounts.trader_account, asset_id)?;

    // Logged before the checks below, so a transaction they fail still says
    // what the order would have done.
    let event = LimitOrderEvent {
        discriminator: LIMIT_ORDER_EVENT_DISCRIMINATOR,
        policy: *accounts.policy.key(),
        client_order_id: args.client_order_id,
        side: args.side,
        reduce_only: reduce_only as u8,
        _padding: [0; 2],
        asset_id,
        price_in_ticks: args.price_in_ticks,
        num_quote_lots_in: placed.num_quote_lots_in,
        num_base_lots_in: placed.num_base_lots_in,
        num_quote_lots_out: placed.num_quote_lots_out,
        num_base_lots_out: placed.num_base_lots_out,
        num_base_lots_posted: rests.map_or(0, |_| placed.num_base_lots_posted),
        order_sequence_number: rests.map_or(0, |id| id.order_sequence_number),
        last_valid_slot,
        position_base_lots,
        collateral_quote_lots: margin.collateral_quote_lots,
        effective_collateral_quote_lots: margin.effective_collateral_quote_lots,
        free_collateral_quote_lots: margin.free_collateral_quote_lots,
        maintenance_margin_quote_lots: margin.maintenance_margin_quote_lots,
    };
    sol_log_data(&[bytemuck::bytes_of(&event)]);

    // --- Checks after the order ------------------------------------------------
    // What filled and what rests cannot together pass the order size, so this
    // only matters if Phoenix ever sizes an order differently from what was asked.
    let filled = placed.num_base_lots_in.max(placed.num_base_lots_out);
    if filled.saturating_add(placed.num_base_lots_posted) > max_order_base_lots {
        return Err(GreenlightError::OrderTooLarge.into());
    }
    // A reduce-only order can only shrink exposure, so it is let through even
    // when the account is already over the position cap or under a floor.
    if !reduce_only {
        // The list now holds this order too, so the worst case counts it.
        let resting = resting_exposure(accounts.policy, asset_id, args.side, slot)?;
        check_position(position_base_lots, resting, args.side, max_position_base_lots)?;
        check_floors(&state, &margin)?;
    }
    Ok(())
}

/// Number of accounts of `cancel_orders` before the dynamic tail.
pub const CANCEL_FIXED_ACCOUNTS: usize = 10;

/// Instruction data of `cancel_orders`, after the one-byte tag. It is followed
/// by `order_count` ids of sixteen bytes each: an order's price in ticks, then
/// its sequence number, both little-endian `u64`s.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct CancelOrdersArgs {
    /// Number of `global_trader_index` accounts in the tail.
    pub global_trader_index_count: u8,
    /// Number of `active_trader_buffer` accounts after those.
    pub active_trader_buffer_count: u8,
    /// How many ids follow. Zero cancels every order the policy has resting in
    /// the market.
    pub order_count: u8,
    pub _padding: [u8; 5],
}

/// Cancel orders an agent has resting, in one market.
///
/// Accounts:
///
/// | # | Account | Notes |
/// | --- | --- | --- |
/// | 0 | the policy's agent, or its owner | signer |
/// | 1 | policy | writable |
/// | 2 | delegate | signed for by this program |
/// | 3 | Phoenix program | |
/// | 4 | Phoenix log authority | |
/// | 5 | Phoenix global config | writable |
/// | 6 | trader account | writable |
/// | 7 | perp asset map | writable |
/// | 8 | orderbook | writable |
/// | 9 | spline collection | writable |
/// | 10.. | global trader index accounts, then active trader buffer accounts | writable |
///
/// Only orders on the policy's own list can be named, so an agent cancels what
/// it placed and never the owner's orders or another agent's. Phoenix skips an
/// id whose order has already filled or run out, so cancelling is safe to
/// repeat.
///
/// It needs no rights beyond being the agent or the owner. A policy that has
/// expired or been stopped can still have its orders cancelled, by either:
/// that only takes orders off the book. It is how the owner clears an agent's
/// orders before removing its policy or stopping every agent.
pub fn cancel_orders(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    const ARGS_LEN: usize = core::mem::size_of::<CancelOrdersArgs>();
    const ID_LEN: usize = 16;
    if data.len() < ARGS_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (args, ids) = data.split_at(ARGS_LEN);
    let args: CancelOrdersArgs = bytemuck::pod_read_unaligned(args);
    let named = args.order_count as usize;
    if args._padding != [0; 5] || named > MAX_RESTING_ORDERS || ids.len() != named * ID_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }

    let gti_end = CANCEL_FIXED_ACCOUNTS + args.global_trader_index_count as usize;
    let atb_end = gti_end + args.active_trader_buffer_count as usize;
    if accounts.len() != atb_end {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [
        signer,
        policy,
        delegate,
        phoenix_program,
        log_authority,
        global_config,
        trader_account,
        perp_asset_map,
        orderbook,
        spline_collection,
    ] = &accounts[..CANCEL_FIXED_ACCOUNTS]
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    if !signer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !policy.is_owned_by(&ID) {
        return Err(GreenlightError::InvalidPolicyAccount.into());
    }
    if phoenix_program.key() != &PHOENIX_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let asset_id = read_asset_id(orderbook)?;

    // Pick the orders out of the policy's list, and clear them from it.
    let mut cancel = [CancelId::new(0, 0); MAX_RESTING_ORDERS];
    let mut count = 0;
    let delegate_bump = {
        let mut policy_data = policy.try_borrow_mut_data()?;
        let (state, list) = Policy::split_mut(&mut policy_data)?;
        if signer.key() != &state.agent && signer.key() != &state.owner {
            return Err(GreenlightError::NotPolicyAgent.into());
        }
        if &state.trader_account != trader_account.key() {
            return Err(GreenlightError::TraderAccountMismatch.into());
        }
        if &state.delegate != delegate.key() {
            return Err(GreenlightError::InvalidDelegate.into());
        }
        let listed = |order: &RestingOrder| order.last_valid_slot != 0 && order.asset_id == asset_id;
        if named == 0 {
            for index in 0..resting::capacity(list) {
                let order = resting::get(list, index);
                if listed(&order) {
                    cancel[count] = CancelId::new(order.price_in_ticks, order.order_sequence_number);
                    count += 1;
                    resting::set(list, index, &RestingOrder::zeroed());
                }
            }
        }
        for named_index in 0..named {
            let id = &ids[named_index * ID_LEN..][..ID_LEN];
            let price_in_ticks = u64::from_le_bytes(id[..8].try_into().unwrap());
            let order_sequence_number = u64::from_le_bytes(id[8..].try_into().unwrap());
            let index = (0..resting::capacity(list))
                .find(|index| {
                    let order = resting::get(list, *index);
                    listed(&order)
                        && order.price_in_ticks == price_in_ticks
                        && order.order_sequence_number == order_sequence_number
                })
                .ok_or(GreenlightError::NotARestingOrder)?;
            cancel[count] = CancelId::new(price_in_ticks, order_sequence_number);
            count += 1;
            resting::set(list, index, &RestingOrder::zeroed());
        }
        state.delegate_bump
    };
    // Nothing of this policy's rests in the market: there is nothing to tell Phoenix.
    if count == 0 {
        return Ok(());
    }

    let cancel_orders = ix::cpi::phoenix::CancelOrdersById {
        phoenix_program,
        log_authority,
        global_config,
        trader: delegate,
        trader_account,
        perp_asset_map,
        global_trader_index: &accounts[CANCEL_FIXED_ACCOUNTS..gti_end],
        active_trader_buffer: &accounts[gti_end..atb_end],
        orderbook,
        spline_collection,
    };
    let bump = [delegate_bump];
    let delegate_seeds = seeds!(DELEGATE_SEED, trader_account.key(), &bump);
    // Eight bytes of tag, four of count, and twenty for each id.
    let mut scratch = ix::cpi::CpiScratch::<
        MAX_CPI_ACCOUNTS,
        { 8 + 4 + MAX_RESTING_ORDERS * 20 },
    >::new(phoenix_program);
    cancel_orders.invoke_signed(
        ix::cpi::phoenix::CancelOrdersByIdArgs { order_ids: &cancel[..count] },
        &[Signer::from(&delegate_seeds)],
        &mut scratch,
    )
}
