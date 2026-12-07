//! `execute_order`: how an agent trades at once. Its orders that wait on the
//! book are in [`crate::limit`], which shares the checks here.
//!
//! The agent holds no Phoenix key. This instruction checks the agent's policy,
//! places the order on Phoenix by CPI signed with the trader account's delegate
//! PDA (its `position_authority`), reads margin back from Hawkeye in the same
//! transaction, and fails the whole transaction if a floor is broken.
//!
//! Checked before the order: agent, trader account, delegate, that the owner
//! has not stopped every agent since the policy was granted, expiry, program
//! ids, that the market is on the policy's list, and the order size against
//! the per-order cap. Checked after it, in the same transaction: the fill
//! against the per-order cap, the position against the position cap, and both
//! margin floors. A reduce-only order skips the position cap and the floors,
//! because it can only shrink exposure and must stay available as the way out.

use bytemuck::{Pod, Zeroable};
use phoenix_rise::accounts::discriminants::PhoenixAccount;
use phoenix_rise::accounts::orderbook::OrderbookHeader;
use phoenix_rise::accounts::trader::Trader;
use phoenix_rise::ix;
use phoenix_rise::ix::hawkeye::ViewMarginReturn;
use phoenix_rise::ix::types::{OrderFlags, SelfTradeBehavior, Side};
use pinocchio::account_info::AccountInfo;
use pinocchio::cpi::get_return_data;
use pinocchio::instruction::Signer;
use pinocchio::log::sol_log_data;
use pinocchio::program_error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::{ProgramResult, seeds};

use crate::delegate::generation_of;
use crate::error::GreenlightError;
use crate::state::{DELEGATE_SEED, Policy, resting};
use crate::{HAWKEYE_PROGRAM_ID, ID, PHOENIX_PROGRAM_ID};

/// Upper bound on accounts in one Phoenix or Hawkeye CPI: eight fixed order
/// accounts plus the dynamic trader-index accounts.
pub const MAX_CPI_ACCOUNTS: usize = 24;

/// Number of accounts before the dynamic tail.
pub const FIXED_ACCOUNTS: usize = 11;

/// First eight bytes of the `Program data:` log line written for an order.
pub const ORDER_EVENT_DISCRIMINATOR: [u8; 8] = *b"grnlt:o1";

/// Instruction data of `execute_order`, after the one-byte tag.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct ExecuteOrderArgs {
    /// Order size in base lots.
    pub num_base_lots: u64,
    /// Worst acceptable price in ticks. 0 means no price limit.
    pub price_in_ticks: u64,
    /// Quote-lot budget for the order. 0 means no budget.
    pub num_quote_lots: u64,
    /// The order fails unless at least this many base lots fill.
    pub min_base_lots_to_fill: u64,
    /// Client order id, little-endian u128.
    pub client_order_id: [u8; 16],
    /// 0 = bid (buy), 1 = ask (sell).
    pub side: u8,
    /// 1 asks Phoenix to treat the order as reduce-only.
    pub reduce_only: u8,
    /// Number of `global_trader_index` accounts in the tail.
    pub global_trader_index_count: u8,
    /// Number of `active_trader_buffer` accounts after those.
    pub active_trader_buffer_count: u8,
    pub _padding: [u8; 4],
}

/// The order event, logged as one base64 `Program data:` line.
///
/// It is written after the order and the margin read but before the
/// post-trade checks. A transaction those checks fail is rolled back, yet its
/// logs keep this event, so a reader can say what the order would have done.
/// Whether the order stood is the transaction's own status, not this event.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct OrderEvent {
    pub discriminator: [u8; 8],
    pub policy: [u8; 32],
    pub client_order_id: [u8; 16],
    pub side: u8,
    pub reduce_only: u8,
    pub _padding: [u8; 2],
    /// Phoenix perp asset id of the order's market.
    pub asset_id: u32,
    /// Phoenix matching-engine response for the order.
    pub num_quote_lots_in: u64,
    pub num_base_lots_in: u64,
    pub num_quote_lots_out: u64,
    pub num_base_lots_out: u64,
    /// The trader account's position in this market after the order, in base
    /// lots. Negative is short.
    pub position_base_lots: i64,
    /// Hawkeye margin read taken after the order.
    pub collateral_quote_lots: i64,
    pub effective_collateral_quote_lots: i64,
    pub free_collateral_quote_lots: i64,
    pub maintenance_margin_quote_lots: u64,
}

const _: () = assert!(core::mem::size_of::<OrderEvent>() == 136);

/// The asset id of the market an orderbook account belongs to.
///
/// Phoenix checks the same account again inside the order CPI. This read only
/// has to be trustworthy enough to pick the policy's limits for the market.
pub(crate) fn read_asset_id(orderbook: &AccountInfo) -> Result<u32, ProgramError> {
    if !orderbook.is_owned_by(&PHOENIX_PROGRAM_ID) {
        return Err(GreenlightError::InvalidOrderbook.into());
    }
    let data = orderbook.try_borrow_data()?;
    let header = data
        .get(..core::mem::size_of::<OrderbookHeader>())
        .and_then(|bytes| bytemuck::try_from_bytes::<OrderbookHeader>(bytes).ok())
        .ok_or(GreenlightError::InvalidOrderbook)?;
    if header.discriminant.to_le_bytes() != PhoenixAccount::Orderbook.discriminant() {
        return Err(GreenlightError::InvalidOrderbook.into());
    }
    Ok(header.asset_id())
}

/// The trader account's signed position in one market, in base lots.
///
/// Read it only after this transaction's own call into Phoenix. While an
/// account has orders resting, Phoenix keeps its live position elsewhere, and
/// brings the trader account up to date when the account next acts.
pub(crate) fn read_position_base_lots(
    trader_account: &AccountInfo,
    asset_id: u32,
) -> Result<i64, ProgramError> {
    let data = trader_account.try_borrow_data()?;
    let trader =
        Trader::try_from_account_bytes(&data).map_err(|_| GreenlightError::InvalidTraderAccount)?;
    Ok(trader
        .positions()
        .find(|(id, _)| *id == u64::from(asset_id))
        .map_or(0, |(_, position)| position.base_lot_position().as_inner()))
}

/// The accounts of an order, as `execute_order` and `place_limit_order` both
/// list them:
///
/// | # | Account | Notes |
/// | --- | --- | --- |
/// | 0 | agent | signer |
/// | 1 | policy | `["policy", trader_account, agent]`. Writable for an order that may rest, which is recorded in it |
/// | 2 | delegate | `["delegate", trader_account]`, signed for by this program. The account there holds the trader account's generation |
/// | 3 | Phoenix program | |
/// | 4 | Hawkeye program | |
/// | 5 | Phoenix log authority | |
/// | 6 | Phoenix global config | writable |
/// | 7 | trader account | writable |
/// | 8 | perp asset map | writable |
/// | 9 | orderbook | writable |
/// | 10 | spline collection | writable |
/// | 11.. | global trader index accounts, then active trader buffer accounts | writable |
pub(crate) struct OrderAccounts<'a> {
    pub agent: &'a AccountInfo,
    pub policy: &'a AccountInfo,
    pub delegate: &'a AccountInfo,
    pub phoenix_program: &'a AccountInfo,
    pub hawkeye_program: &'a AccountInfo,
    pub log_authority: &'a AccountInfo,
    pub global_config: &'a AccountInfo,
    pub trader_account: &'a AccountInfo,
    pub perp_asset_map: &'a AccountInfo,
    pub orderbook: &'a AccountInfo,
    pub spline_collection: &'a AccountInfo,
    pub global_trader_index: &'a [AccountInfo],
    pub active_trader_buffer: &'a [AccountInfo],
}

impl<'a> OrderAccounts<'a> {
    /// Take an instruction's accounts apart, given how many of each kind of
    /// trader-index account its data says follow the fixed ones.
    pub(crate) fn split(
        accounts: &'a [AccountInfo],
        global_trader_index_count: u8,
        active_trader_buffer_count: u8,
    ) -> Result<Self, ProgramError> {
        let gti_end = FIXED_ACCOUNTS + global_trader_index_count as usize;
        let atb_end = gti_end + active_trader_buffer_count as usize;
        if accounts.len() != atb_end {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let [
            agent,
            policy,
            delegate,
            phoenix_program,
            hawkeye_program,
            log_authority,
            global_config,
            trader_account,
            perp_asset_map,
            orderbook,
            spline_collection,
        ] = &accounts[..FIXED_ACCOUNTS]
        else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        Ok(Self {
            agent,
            policy,
            delegate,
            phoenix_program,
            hawkeye_program,
            log_authority,
            global_config,
            trader_account,
            perp_asset_map,
            orderbook,
            spline_collection,
            global_trader_index: &accounts[FIXED_ACCOUNTS..gti_end],
            active_trader_buffer: &accounts[gti_end..atb_end],
        })
    }

    /// The Hawkeye margin read for the trader account, as it stands now.
    pub(crate) fn view_margin(&self) -> Result<ViewMarginReturn, ProgramError> {
        let view_margin = ix::cpi::hawkeye::ViewMargin {
            hawkeye_program: self.hawkeye_program,
            phoenix_program: self.phoenix_program,
            global_config: self.global_config,
            global_trader_index: self.global_trader_index,
            active_trader_buffer: self.active_trader_buffer,
            perp_asset_map: self.perp_asset_map,
            trader: self.trader_account,
        };
        let mut scratch = ix::cpi::CpiScratch::<
            MAX_CPI_ACCOUNTS,
            { ix::cpi::hawkeye::ViewMargin::DATA_LEN },
        >::new(self.hawkeye_program);
        view_margin.invoke_and_decode(&mut scratch)
    }
}

/// What an agent's policy allows in the market of its order, once the checks
/// every order goes through have passed.
pub(crate) struct Allowed {
    pub state: Policy,
    /// Phoenix perp asset id of the order's market.
    pub asset_id: u32,
    pub max_order_base_lots: u64,
    pub max_position_base_lots: u64,
    /// The network's clock when the order was checked.
    pub slot: u64,
    pub unix_timestamp: i64,
}

/// The checks every order goes through before anything is sent to Phoenix:
/// the agent, the trader account, the delegate, that the owner has not stopped
/// every agent since the policy was granted, expiry, the program ids, and that
/// the market is on the policy's list.
pub(crate) fn check_policy(accounts: &OrderAccounts) -> Result<Allowed, ProgramError> {
    if !accounts.agent.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts.policy.is_owned_by(&ID) {
        return Err(GreenlightError::InvalidPolicyAccount.into());
    }
    // A policy is known by its type and its version, not by its size.
    let state: Policy = {
        let policy_data = accounts.policy.try_borrow_data()?;
        *Policy::from_bytes(&policy_data)?
    };
    if &state.agent != accounts.agent.key() {
        return Err(GreenlightError::NotPolicyAgent.into());
    }
    if &state.trader_account != accounts.trader_account.key() {
        return Err(GreenlightError::TraderAccountMismatch.into());
    }
    if &state.delegate != accounts.delegate.key() {
        return Err(GreenlightError::InvalidDelegate.into());
    }
    // Stopped: the owner has stopped every agent since this policy was granted
    // or last renewed. The generation is kept at the delegate address, which
    // the compare above has just pinned, so an agent cannot pass another
    // account to slip a stop.
    if state.generation != generation_of(accounts.delegate)? {
        return Err(GreenlightError::PolicyStopped.into());
    }
    let clock = Clock::get()?;
    if clock.unix_timestamp >= state.expires_at {
        return Err(GreenlightError::PolicyExpired.into());
    }

    // The delegate signs whatever program sits in this slot, so it must be
    // Phoenix itself.
    if accounts.phoenix_program.key() != &PHOENIX_PROGRAM_ID
        || accounts.hawkeye_program.key() != &HAWKEYE_PROGRAM_ID
    {
        return Err(ProgramError::IncorrectProgramId);
    }

    let asset_id = read_asset_id(accounts.orderbook)?;
    let (max_order_base_lots, max_position_base_lots) = state
        .limits()
        .iter()
        .find(|limit| limit.asset_id == asset_id)
        .map(|limit| (limit.max_order_base_lots, limit.max_position_base_lots))
        .ok_or(GreenlightError::MarketNotAllowed)?;
    Ok(Allowed {
        state,
        asset_id,
        max_order_base_lots,
        max_position_base_lots,
        slot: clock.slot,
        unix_timestamp: clock.unix_timestamp,
    })
}

/// The base lots the policy's agent could still be filled for on one side of
/// one market by orders it has resting: see [`resting::exposure`].
pub(crate) fn resting_exposure(
    policy: &AccountInfo,
    asset_id: u32,
    side: u8,
    slot: u64,
) -> Result<u64, ProgramError> {
    let data = policy.try_borrow_data()?;
    let (_, list) = Policy::split(&data)?;
    Ok(resting::exposure(list, asset_id, side, slot))
}

/// The position cap, for the worst case.
///
/// The position after the order has to be within the cap. So does the
/// position it would become if every order the agent has resting on the
/// order's side filled as well: nothing checks those when they fill.
pub(crate) fn check_position(
    position_base_lots: i64,
    resting_base_lots: u64,
    side: u8,
    max_position_base_lots: u64,
) -> ProgramResult {
    let position = i128::from(position_base_lots);
    let resting = i128::from(resting_base_lots);
    let worst = if side == Side::Bid as u8 { position + resting } else { position - resting };
    let max = u128::from(max_position_base_lots);
    if position.unsigned_abs() > max || worst.unsigned_abs() > max {
        return Err(GreenlightError::PositionTooLarge.into());
    }
    Ok(())
}

/// Both margin floors, against a margin read taken after the order.
pub(crate) fn check_floors(state: &Policy, margin: &ViewMarginReturn) -> ProgramResult {
    if margin.free_collateral_quote_lots < state.min_free_collateral {
        return Err(GreenlightError::BelowMinFreeCollateral.into());
    }
    if margin.effective_collateral_quote_lots < state.collateral_floor {
        return Err(GreenlightError::BelowCollateralFloor.into());
    }
    Ok(())
}

/// Place a market order through an agent's policy. Accounts: see
/// [`OrderAccounts`]. Data: [`ExecuteOrderArgs`].
pub fn execute_order(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != core::mem::size_of::<ExecuteOrderArgs>() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let args: ExecuteOrderArgs = bytemuck::pod_read_unaligned(data);
    let accounts = OrderAccounts::split(
        accounts,
        args.global_trader_index_count,
        args.active_trader_buffer_count,
    )?;

    // --- Policy checks -----------------------------------------------------
    let Allowed {
        state,
        asset_id,
        max_order_base_lots,
        max_position_base_lots,
        slot,
        ..
    } = check_policy(&accounts)?;

    if args.reduce_only > 1 || args._padding != [0; 4] {
        return Err(ProgramError::InvalidInstructionData);
    }
    let side = match args.side {
        0 => Side::Bid,
        1 => Side::Ask,
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    let reduce_only = state.reduce_only == 1 || args.reduce_only == 1;

    // --- Size checks ---------------------------------------------------------
    // With no base size, Phoenix would size the order by its quote budget
    // alone and the per-order cap would mean nothing.
    if args.num_base_lots == 0 {
        return Err(GreenlightError::OrderSizeZero.into());
    }
    if args.num_base_lots > max_order_base_lots {
        return Err(GreenlightError::OrderTooLarge.into());
    }

    // --- Order, signed by the delegate PDA -----------------------------------
    let place_order = ix::cpi::phoenix::PlaceMarketOrder {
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
        { ix::cpi::phoenix::PlaceMarketOrder::MAX_DATA_LEN },
    >::new(accounts.phoenix_program);
    place_order.invoke_signed(
        ix::cpi::phoenix::PlaceMarketOrderArgs {
            side,
            price_in_ticks: (args.price_in_ticks != 0).then_some(args.price_in_ticks),
            num_base_lots: args.num_base_lots,
            num_quote_lots: (args.num_quote_lots != 0).then_some(args.num_quote_lots),
            min_base_lots_to_fill: args.min_base_lots_to_fill,
            min_quote_lots_to_fill: 0,
            self_trade_behavior: SelfTradeBehavior::CancelProvide,
            match_limit: None,
            client_order_id: u128::from_le_bytes(args.client_order_id),
            last_valid_slot: None,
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

    // Return data is overwritten by the next CPI, so read the fill now.
    let fill = get_return_data()
        .filter(|data| data.program_id() == &PHOENIX_PROGRAM_ID)
        .and_then(|data| {
            ix::return_data::decode_matching_engine_cpi_response(data.as_slice()).ok()
        })
        .unwrap_or_default();

    // --- Post-trade margin read ----------------------------------------------
    let margin = accounts.view_margin()?;
    let position_base_lots = read_position_base_lots(accounts.trader_account, asset_id)?;

    // Logged before the checks below, so a transaction they fail still says
    // what the order would have done.
    let event = OrderEvent {
        discriminator: ORDER_EVENT_DISCRIMINATOR,
        policy: *accounts.policy.key(),
        client_order_id: args.client_order_id,
        side: args.side,
        reduce_only: reduce_only as u8,
        _padding: [0; 2],
        asset_id,
        num_quote_lots_in: fill.num_quote_lots_in,
        num_base_lots_in: fill.num_base_lots_in,
        num_quote_lots_out: fill.num_quote_lots_out,
        num_base_lots_out: fill.num_base_lots_out,
        position_base_lots,
        collateral_quote_lots: margin.collateral_quote_lots,
        effective_collateral_quote_lots: margin.effective_collateral_quote_lots,
        free_collateral_quote_lots: margin.free_collateral_quote_lots,
        maintenance_margin_quote_lots: margin.maintenance_margin_quote_lots,
    };
    sol_log_data(&[bytemuck::bytes_of(&event)]);

    // --- Post-trade checks ---------------------------------------------------
    // The fill is the taker's base lots in for a sell and out for a buy. It
    // cannot pass the order size, so this only matters if Phoenix ever sizes
    // an order differently from what was asked.
    if fill.num_base_lots_in.max(fill.num_base_lots_out) > max_order_base_lots {
        return Err(GreenlightError::OrderTooLarge.into());
    }
    // A reduce-only order can only shrink exposure, so it is let through even
    // when the account is already over the position cap or under a floor.
    // Otherwise the agent could not close a losing position.
    if !reduce_only {
        // What the agent has resting on this side counts too: see `check_position`.
        let resting = resting_exposure(accounts.policy, asset_id, args.side, slot)?;
        check_position(position_base_lots, resting, args.side, max_position_base_lots)?;
        check_floors(&state, &margin)?;
    }
    Ok(())
}
