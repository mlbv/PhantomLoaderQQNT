// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

pub mod cli;
pub mod os;
mod setup;

pub type Result<T> = std::result::Result<T, String>;

pub fn run(options: &cli::Options) -> Result<u32> {
    os::retain_current_image()?;
    setup::run(options)
}
