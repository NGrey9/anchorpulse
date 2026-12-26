// SECURITY TEST FIXTURE — INTENTIONALLY VULNERABLE ANCHOR PROGRAM
// DO NOT DEPLOY TO MAINNET OR DEVNET.
// Demonstrates all 8 AnchorPulse static security pre-flight rules (AP-SEC-001 through AP-SEC-008).

use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_lang::solana_program::system_instruction;

declare_id!("Vau1tVu1n1111111111111111111111111111111111");

#[program]
pub mod treasury_vault_vulnerable {
    use super::*;

    // Triggers AP-SEC-004 (init_if_needed without is_initialized guard)
    pub fn initialize_vault(ctx: Context<InitializeVault>, vault_id: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.authority = ctx.accounts.authority.key();
        vault.vault_id = vault_id;
        vault.balance = 0;
        vault.bump = ctx.bumps.vault;
        Ok(())
    }

    // Triggers AP-SEC-006 (unchecked arithmetic +=)
    pub fn deposit(ctx: Context<Deposit>, amount: u128) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance + (amount as u64);
        Ok(())
    }

    // Triggers AP-SEC-001 (missing Signer on authority), AP-SEC-002 (missing /// CHECK:),
    // AP-SEC-003 (missing has_one on mutable vault), AP-SEC-006 (unchecked subtraction)
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance - amount;
        Ok(())
    }

    // Triggers AP-SEC-005 (unchecked invoke CPI using AccountInfo target_program without ID check)
    pub fn execute_cpi_transfer(ctx: Context<ExecuteCpiTransfer>, amount: u64) -> Result<()> {
        let ix = system_instruction::transfer(
            ctx.accounts.authority.key,
            ctx.accounts.recipient.key,
            amount,
        );
        invoke(
            &ix,
            &[
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.recipient.to_account_info(),
                ctx.accounts.target_program.to_account_info(),
            ],
        )?;
        Ok(())
    }

    // Triggers AP-SEC-007 (manual lamport drain without data zeroing / CLOSED_ACCOUNT_DISCRIMINATOR)
    pub fn close_vault(ctx: Context<CloseVaultManual>) -> Result<()> {
        let vault_info = ctx.accounts.vault.to_account_info();
        let dest_info = ctx.accounts.authority.to_account_info();
        let lamports = vault_info.lamports();
        **dest_info.try_borrow_mut_lamports()? = dest_info.lamports() + lamports;
        **vault_info.try_borrow_mut_lamports()? = 0;
        Ok(())
    }

    // Triggers AP-SEC-008 (non-canonical bump via create_program_address & user-supplied bump arg)
    pub fn claim_with_custom_bump(
        ctx: Context<ClaimWithCustomBump>,
        custom_bump: u8,
    ) -> Result<()> {
        let _derived = Pubkey::create_program_address(
            &[b"vault", ctx.accounts.authority.key.as_ref(), &[custom_bump]],
            ctx.program_id,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(vault_id: u64)]
pub struct InitializeVault<'info> {
    #[account(
        init_if_needed,
        payer = authority,
        space = 8 + 32 + 8 + 8 + 1,
        seeds = [b"vault", authority.key().as_ref(), &vault_id.to_le_bytes()],
        bump
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct ExecuteCpiTransfer<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    /// CHECK: Recipient receives SOL transfer in this fixture
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    /// CHECK: Intentionally unchecked CPI target program for AP-SEC-005 test
    pub target_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct CloseVaultManual<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(custom_bump: u8)]
pub struct ClaimWithCustomBump<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref()],
        bump = custom_bump
    )]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub vault_id: u64,
    pub balance: u64,
    pub bump: u8,
}

#[error_code]
pub enum VaultError {
    #[msg("Amount must be greater than zero.")]
    ZeroAmount,
    #[msg("Insufficient vault balance.")]
    InsufficientFunds,
}
