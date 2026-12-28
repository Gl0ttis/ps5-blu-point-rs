#![no_std]
#![no_main]

pub mod post_esc;
pub mod repair;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
