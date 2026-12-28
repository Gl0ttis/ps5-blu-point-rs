pub mod dhcp6;

pub const DHCP6_SOLICIT: u8 = 1;
pub const DHCP6_ADVERTISE: u8 = 2;
pub const DHCP6_REQUEST: u8 = 3;
pub const DHCP6_REPLY: u8 = 7;

pub const OPT_CLIENTID: u16 = 1;
pub const OPT_SERVERID: u16 = 2;
pub const OPT_IA_NA: u16 = 3;
pub const OPT_IA_ADDR: u16 = 5;
pub const OPT_STATUS: u16 = 13;
pub const OPT_DNS_SERVERS: u16 = 23;

pub const DS_OFF: u64 = 0x300;
