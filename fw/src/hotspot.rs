//! The box's own hotspot, and the server behind it.

use core::cell::RefCell;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use dv300_link::server::Session;
use dv300_link::MAX_FRAME;
use dv300_vault::vault::Vault;
use edge_dhcp::io::{self as dhcp, DEFAULT_SERVER_PORT};
use edge_dhcp::server::{Server, ServerOptions};
use edge_nal::UdpBind;
use edge_nal_embassy::{Udp, UdpBuffers};
use embassy_executor::Spawner;
use embassy_net::tcp::TcpSocket;
use embassy_net::{Ipv4Cidr, Runner, Stack, StackResources, StaticConfigV4};
use embassy_time::{Duration, Timer};
use embedded_io_async::{Read, Write};
use esp_hal::peripherals::WIFI;
use esp_hal::rng::Trng;
use esp_println::println;
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::{AuthenticationMethodConfig, Config, ControllerConfig, Interface, WifiController};
use static_cell::StaticCell;

/// Placeholders. In the real thing the owner picks these at set-up.
pub const SSID: &str = "dv300-dev";
pub const PASSWORD: &str = "dv300-dev";

const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 4, 1);
const PORT: u16 = 3300;
/// Hang up on a phone that says nothing for this long.
const SILENCE: Duration = Duration::from_secs(60);

/// Open the hotspot and serve until cancelled. The caller resets the chip
/// afterwards, which is what turns the radio off again for certain.
pub async fn run(spawner: Spawner, wifi: WIFI<'static>, vault: &RefCell<&mut Vault>) {
    let password = PASSWORD.try_into().expect("fits");
    let ap = AccessPointConfig::default()
        .with_ssid(SSID.try_into().expect("fits"))
        .with_authentication(AuthenticationMethodConfig::Wpa2Personal(password));
    let config = ControllerConfig::default().with_initial_config(Config::AccessPoint(ap));
    let _controller = match WifiController::new(wifi, config) {
        Ok(c) => c,
        Err(e) => return println!("the radio did not start: {e:?}"),
    };
    // The radio is on now, and feeds the random generator.
    let trng = Trng::try_new().expect("the radio is on");
    let mut seed = [0; 8];
    trng.read(&mut seed);

    static RESOURCES: StaticCell<StackResources<4>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        Interface::access_point(),
        embassy_net::Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(ADDRESS, 24),
            gateway: None,
            dns_servers: Default::default(),
        }),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    spawner.spawn(network(runner).expect("spawned once"));
    spawner.spawn(hand_out_addresses(stack).expect("spawned once"));

    println!("hotspot \"{SSID}\" is up, password \"{PASSWORD}\", box at {ADDRESS}:{PORT}");
    let (mut rx, mut tx) = ([0; 1024], [0; 1024]);
    loop {
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(SILENCE));
        if socket.accept(PORT).await.is_err() {
            continue;
        }
        println!("phone connected");
        // Ends when the phone leaves, stalls or misbehaves.
        let _ = serve(&mut socket, vault, &trng).await;
        let _ = socket.flush().await;
        socket.close();
        // Let the goodbye go out.
        Timer::after(Duration::from_millis(100)).await;
        socket.abort();
        println!("phone gone; {}", crate::describe(&vault.borrow()));
    }
}

async fn serve(socket: &mut TcpSocket<'_>, vault: &RefCell<&mut Vault>, trng: &Trng) -> Result<(), ()> {
    let mut session = Session::new();
    let mut buf = [0; MAX_FRAME];
    loop {
        let mut len = [0; 2];
        socket.read_exact(&mut len).await.map_err(drop)?;
        let frame = buf.get_mut(..u16::from_be_bytes(len) as usize).ok_or(())?;
        socket.read_exact(frame).await.map_err(drop)?;
        let reply = session.handle(&mut vault.borrow_mut(), frame, &mut |out| trng.read(out)).map_err(drop)?;
        let len = u16::try_from(reply.len()).map_err(drop)?;
        socket.write_all(&len.to_be_bytes()).await.map_err(drop)?;
        socket.write_all(&reply).await.map_err(drop)?;
        socket.flush().await.map_err(drop)?;
    }
}

#[embassy_executor::task]
async fn network(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

/// DHCP, so that phones can join without being configured. It names no gateway:
/// there is no internet here.
#[embassy_executor::task]
async fn hand_out_addresses(stack: Stack<'static>) {
    let mut packet = [0; 1500];
    let buffers = UdpBuffers::<1, 1024, 1024, 4>::new();
    let udp = Udp::new(stack, &buffers);
    let any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DEFAULT_SERVER_PORT));
    let mut socket = udp.bind(any).await.expect("nothing else uses UDP");
    loop {
        let mut server = Server::<_, 8>::new_with_et(ADDRESS);
        let _ = dhcp::server::run(&mut server, &ServerOptions::new(ADDRESS, None), &mut socket, &mut packet).await;
        Timer::after(Duration::from_millis(500)).await;
    }
}
