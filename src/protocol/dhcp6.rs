
pub fn dhcp6_option(opt_type: u16, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&opt_type.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

pub fn dhcp6_msg(msg_type: u8, txid: &[u8], options: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + options.len());
    buf.push(msg_type);
    buf.extend_from_slice(&txid[..3]);
    buf.extend_from_slice(options);
    buf
}

pub fn server_duid() -> Vec<u8> {
    let mut duid = vec![0u8; 14];
    duid[0..2].copy_from_slice(&3u16.to_be_bytes()); // DUID-LL
    duid[2..4].copy_from_slice(&1u16.to_be_bytes()); // HW type Ethernet
    duid[4..10].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]);
    duid
}

pub fn parse_dhcp6(data: &[u8]) -> Option<(u8, [u8; 3], Vec<(u16, Vec<u8>)>)> {
    if data.len() < 4 {
        return None;
    }
    let msg_type = data[0];
    let mut txid = [0u8; 3];
    txid.copy_from_slice(&data[1..4]);

    let mut opts = Vec::new();
    let mut pos = 4;
    while pos + 4 <= data.len() {
        let opt_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let opt_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + opt_len > data.len() {
            break;
        }
        opts.push((opt_type, data[pos..pos + opt_len].to_vec()));
        pos += opt_len;
    }

    Some((msg_type, txid, opts))
}

pub fn extract_iaid(ia_na_data: &[u8]) -> [u8; 4] {
    if ia_na_data.len() >= 4 {
        let mut iaid = [0u8; 4];
        iaid.copy_from_slice(&ia_na_data[..4]);
        iaid
    } else {
        [0u8; 4]
    }
}
