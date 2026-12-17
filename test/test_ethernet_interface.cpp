#include "config_parser.hpp"
#include "ipaddress.hpp"
#include "mock_ethernet_interface.hpp"
#include "test_network_manager.hpp"

#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>

#include <sdbusplus/bus.hpp>
#include <stdplus/gtest/tmp.hpp>
#include <xyz/openbmc_project/Common/error.hpp>

#include <fstream>
#include <string_view>

#include <gtest/gtest.h>

namespace phosphor
{
namespace network
{

using sdbusplus::xyz::openbmc_project::Common::Error::InvalidArgument;
using std::literals::string_literals::operator""s;
using testing::Key;
using testing::UnorderedElementsAre;
using stdplus::operator""_sub;

class TestEthernetInterface : public stdplus::gtest::TestWithTmp
{
  public:
    stdplus::Pinned<sdbusplus::bus_t> bus;
    std::filesystem::path confDir;
    TestManager manager;
    MockEthernetInterface interface;
    TestEthernetInterface() :
        bus(sdbusplus::bus::new_default()), confDir(CaseTmpDir()),
        manager(bus, "/xyz/openbmc_test/network", confDir),
        interface(makeInterface(bus, manager))

    {}

    static MockEthernetInterface makeInterface(
        stdplus::PinnedRef<sdbusplus::bus_t> bus, TestManager& manager)
    {
        AllIntfInfo info{InterfaceInfo{
            .type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "test0"}};
        return {bus, manager, info,
                sdbusplus::object_path("/xyz/openbmc_test/network"),
                config::Parser()};
    }

    auto createIPObject(IP::Protocol addressType, const std::string& ipaddress,
                        uint8_t subnetMask)
    {
        return interface.ip(addressType, ipaddress, subnetMask, "");
    }

    auto createStaticGatewayObject(const std::string& gateway,
                                   IP::Protocol protocol)
    {
        return interface.staticGateway(gateway, protocol);
    }

    void setNtpServers()
    {
        ServerList ntpServers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
        interface.EthernetInterfaceIntf::ntpServers(ntpServers);
    }

    ServerList getNtpServers()
    {
        return interface.EthernetInterfaceIntf::ntpServers();
    }
};

TEST_F(TestEthernetInterface, Fields)
{
    EXPECT_EQ(0, interface.mtu());
    EXPECT_EQ("", interface.macAddress());
    EXPECT_FALSE(interface.linkUp());

    constexpr stdplus::EtherAddr mac{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    constexpr unsigned mtu = 150;

    AllIntfInfo info{InterfaceInfo{
        .type = ARPHRD_ETHER,
        .idx = 2,
        .flags = IFF_RUNNING,
        .name = "test1",
        .mac = mac,
        .mtu = mtu}};
    MockEthernetInterface intf(
        bus, manager, info, sdbusplus::object_path("/xyz/openbmc_test/network"),
        config::Parser());

    EXPECT_EQ(mtu, intf.mtu());
    EXPECT_EQ(stdplus::toStr(mac), intf.macAddress());
    EXPECT_TRUE(intf.linkUp());
}

TEST_F(TestEthernetInterface, NoIPaddress)
{
    EXPECT_TRUE(interface.addrs.empty());
}

TEST_F(TestEthernetInterface, AddIPAddress)
{
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "127.0.0.1", 16),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "127.0.0.1", 32),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv4, "192.168.1.1", 0),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "::1", 64),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "::", 128),
                 InvalidArgument);
    EXPECT_THROW(createIPObject(IP::Protocol::IPv6, "fe80::1", 0),
                 InvalidArgument);

    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    EXPECT_THAT(interface.addrs,
                UnorderedElementsAre(Key("10.10.10.10/16"_sub)));
}

TEST_F(TestEthernetInterface, AddMultipleAddress)
{
    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    createIPObject(IP::Protocol::IPv4, "20.20.20.20", 16);
    EXPECT_THAT(interface.addrs,
                UnorderedElementsAre(Key("10.10.10.10/16"_sub),
                                     Key("20.20.20.20/16"_sub)));
}

TEST_F(TestEthernetInterface, DeleteIPAddress)
{
    createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    createIPObject(IP::Protocol::IPv4, "20.20.20.20", 16);
    interface.addrs.at("10.10.10.10/16"_sub)->delete_();
    EXPECT_THAT(interface.addrs,
                UnorderedElementsAre(Key("20.20.20.20/16"_sub)));
}

TEST_F(TestEthernetInterface, DeleteNonStaticIPv4AddressNotAllowed)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    // flags=0 (no IFA_F_PERMANENT) → addAddr() falls through to
    // dhcpIsEnabled(), which returns true because the test fixture uses an
    // empty config::Parser.
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "10.10.10.10/16"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = 0});

    auto& addr = interface.addrs.at("10.10.10.10/16"_sub);
    EXPECT_EQ(IP::AddressOrigin::DHCP, addr->origin());
    EXPECT_THROW(addr->delete_(), NotAllowed);

    EXPECT_EQ(1u, interface.addrs.size());
}

TEST_F(TestEthernetInterface, DeleteNonStaticIPv6AddressNotAllowed)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    // flags=0 (no IFA_F_PERMANENT) → addAddr() falls through to
    // dhcpIsEnabled(), which returns true because the test fixture uses an
    // empty config::Parser.
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "2001:db8::1/64"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = 0});

    // IFA_F_NOPREFIXROUTE | IFA_F_MANAGETEMPADDR → addAddr() hits the explicit
    // SLAAC branch, assigning AddressOrigin::SLAAC regardless of
    // dhcpIsEnabled().
    interface.addAddr({.ifidx = 1,
                       .ifaddr = "2001:db8::2/64"_sub,
                       .scope = RT_SCOPE_UNIVERSE,
                       .flags = IFA_F_NOPREFIXROUTE | IFA_F_MANAGETEMPADDR});

    auto& dhcpAddr = interface.addrs.at("2001:db8::1/64"_sub);
    auto& slaacAddr = interface.addrs.at("2001:db8::2/64"_sub);

    EXPECT_EQ(IP::AddressOrigin::DHCP, dhcpAddr->origin());
    EXPECT_EQ(IP::AddressOrigin::SLAAC, slaacAddr->origin());
    EXPECT_THROW(dhcpAddr->delete_(), NotAllowed);
    EXPECT_THROW(slaacAddr->delete_(), NotAllowed);

    EXPECT_EQ(2u, interface.addrs.size());
}

TEST_F(TestEthernetInterface, CheckObjectPath)
{
    auto path = createIPObject(IP::Protocol::IPv4, "10.10.10.10", 16);
    EXPECT_EQ(path.parent_path(), "/xyz/openbmc_test/network/test0");
    EXPECT_EQ(path.filename(), "10.10.10.10/16");
}

TEST_F(TestEthernetInterface, addStaticNameServers)
{
    ServerList servers = {"9.1.1.1", "9.2.2.2", "9.3.3.3"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNameServers(servers);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers, parser.map.getValueStrings("Network", "DNS"));
}

TEST_F(TestEthernetInterface, getDynamicNameServers)
{
    ServerList servers = {"9.1.1.1", "9.2.2.2", "9.3.3.3"};
    EXPECT_CALL(interface, getNameServerFromResolvd())
        .WillRepeatedly(testing::Return(servers));
    EXPECT_EQ(interface.getNameServerFromResolvd(), servers);
}

TEST_F(TestEthernetInterface, setDomainName)
{
    ServerList domains = {"example.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.domainName(domains);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(domains, parser.map.getValueStrings("Network", "Domains"));
}

TEST_F(TestEthernetInterface, loadDomainName)
{
    ServerList domains = {"example.com", "example.org"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.domainName(domains);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    interface.EthernetInterfaceIntf::domainName(ServerList{});
    interface.loadDomainName(parser);
    EXPECT_EQ(domains, interface.domainName());
}

TEST_F(TestEthernetInterface, addStaticNTPServers)
{
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers);
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addNTPServers)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    EXPECT_THROW(interface.ntpServers(servers), NotAllowed);
}

TEST_F(TestEthernetInterface, getNTPServers)
{
    ServerList servers = {"10.1.1.1", "10.2.2.2", "10.3.3.3"};
    setNtpServers();
    EXPECT_EQ(getNtpServers(), servers);
}

TEST_F(TestEthernetInterface, addGateway)
{
    std::string gateway = "10.3.3.3";
    interface.defaultGateway(gateway);
    EXPECT_EQ(interface.defaultGateway(), gateway);
    EXPECT_THROW(interface.defaultGateway6("127.0.0.10"), InvalidArgument);
    EXPECT_THROW(interface.defaultGateway6("0.0.0.0"), InvalidArgument);
    EXPECT_THROW(interface.defaultGateway6("224.1.0.0"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway(), gateway);
    interface.defaultGateway("");
    EXPECT_EQ(interface.defaultGateway(), "");
    interface.defaultGateway("0.0.0.0");
    EXPECT_EQ(interface.defaultGateway(), "");
}

TEST_F(TestEthernetInterface, addGateway6)
{
    std::string gateway6 = "2001:db8::1";
    interface.defaultGateway6(gateway6);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    EXPECT_THROW(interface.defaultGateway6("::1"), InvalidArgument);
    EXPECT_THROW(interface.defaultGateway6("fe80::1"), InvalidArgument);
    EXPECT_EQ(interface.defaultGateway6(), gateway6);
    interface.defaultGateway6("");
    EXPECT_EQ(interface.defaultGateway6(), "");
    interface.defaultGateway6("::");
    EXPECT_EQ(interface.defaultGateway6(), "");
}

TEST_F(TestEthernetInterface, DHCPEnabled)
{
    EXPECT_CALL(manager.mockReload, schedule())
        .WillRepeatedly(testing::Return());

    using DHCPConf = EthernetInterfaceIntf::DHCPConf;
    auto test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(conf, interface.dhcpEnabled());
        EXPECT_EQ(dhcp4, interface.dhcp4());
        EXPECT_EQ(dhcp6, interface.dhcp6());
        EXPECT_EQ(ra, interface.ipv6AcceptRA());
    };
    test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/true);

    auto set_test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(conf, interface.dhcpEnabled(conf));
        test(conf, dhcp4, dhcp6, ra);
    };
    set_test(DHCPConf::none, /*dhcp4=*/false, /*dhcp6=*/false, /*ra=*/false);
    set_test(DHCPConf::v4, /*dhcp4=*/true, /*dhcp6=*/false, /*ra=*/false);
    set_test(DHCPConf::v6stateless, /*dhcp4=*/false, /*dhcp6=*/false,
             /*ra=*/true);
    set_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/true);
    set_test(DHCPConf::v4v6stateless, /*dhcp4=*/true, /*dhcp6=*/false,
             /*ra=*/true);
    set_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/true);

    auto ind_test = [&](DHCPConf conf, bool dhcp4, bool dhcp6, bool ra) {
        EXPECT_EQ(dhcp4, interface.dhcp4(dhcp4));
        EXPECT_EQ(dhcp6, interface.dhcp6(dhcp6));
        EXPECT_EQ(ra, interface.ipv6AcceptRA(ra));
        test(conf, dhcp4, dhcp6, ra);
    };
    ind_test(DHCPConf::none, /*dhcp4=*/false, /*dhcp6=*/false, /*ra=*/false);
    ind_test(DHCPConf::v4, /*dhcp4=*/true, /*dhcp6=*/false, /*ra=*/false);
    ind_test(DHCPConf::v6stateless, /*dhcp4=*/false, /*dhcp6=*/false,
             /*ra=*/true);
    ind_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/false);
    set_test(DHCPConf::v6, /*dhcp4=*/false, /*dhcp6=*/true, /*ra=*/true);
    ind_test(DHCPConf::v4v6stateless, /*dhcp4=*/true, /*dhcp6=*/false,
             /*ra=*/true);
    ind_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/false);
    set_test(DHCPConf::both, /*dhcp4=*/true, /*dhcp6=*/true, /*ra=*/true);
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidIPv4)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"10.1.1.1", "10.2.2.2"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Try to set invalid IPv4 with negative octets
    ServerList invalidServers = {"-8.-8.-8.-8"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidIPv4_OutOfRange)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"8.8.8.8"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Try to set invalid IPv4 out of range
    ServerList invalidServers = {"256.256.256.256"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidSpecialChar)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"pool.ntp.org"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Test with @ symbol
    ServerList servers1 = {"ntp@server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Test with ! symbol
    ServerList servers2 = {"ntp!server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers2), InvalidArgument);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));

    // Test with underscore
    ServerList servers3 = {"ntp_server.com"};
    EXPECT_THROW(interface.staticNTPServers(servers3), InvalidArgument);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidHyphens)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"time.google.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Leading hyphen
    ServerList servers1 = {"-ntp.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Trailing hyphen
    ServerList servers2 = {"ntp-.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers2), InvalidArgument);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_InvalidDots)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"1.1.1.1"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Leading dot
    ServerList servers1 = {".ntp.example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers1), InvalidArgument);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser1.map.getValueStrings("Network", "NTP"));

    // Trailing dot
    ServerList servers2 = {"ntp.example.com."};
    ServerList servers_remove_trail_dot = {"ntp.example.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers_remove_trail_dot);

    // Double dot
    ServerList servers3 = {"ntp..example.com"};
    EXPECT_THROW(interface.staticNTPServers(servers3), InvalidArgument);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers_remove_trail_dot,
              parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_MixedValidInvalid)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"9.9.9.9"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Mix of valid and invalid - should reject all
    ServerList servers = {"pool.ntp.org", "invalid@server.com", "8.8.8.8"};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_ValidAfterInvalid)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set initial valid servers
    ServerList initialServers = {"1.2.3.4"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(initialServers);

    // Try invalid
    ServerList invalidServers = {"-8.-8.-8.-8"};
    EXPECT_THROW(interface.staticNTPServers(invalidServers), InvalidArgument);

    // Verify initial servers still in config
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(initialServers, parser1.map.getValueStrings("Network", "NTP"));

    // Then set valid servers - should succeed
    ServerList validServers = {"pool.ntp.org", "8.8.8.8"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Verify valid servers were set in config
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser2.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_EmptyString)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"time.nist.gov"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    ServerList servers = {""};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_TooLong)
{
    using namespace sdbusplus::xyz::openbmc_project::Common::Error;

    // Set valid servers first
    ServerList validServers = {"ntp.ubuntu.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(validServers);

    // Create a string longer than 253 characters
    std::string longServer(254, 'a');
    longServer += ".com";
    ServerList servers = {longServer};
    EXPECT_THROW(interface.staticNTPServers(servers), InvalidArgument);

    // Verify NTP servers were not modified - check config file
    config::Parser parser((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(validServers, parser.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, addStaticNTPServers_ValidEdgeCases)
{
    // 63 character label (maximum valid)
    std::string validLabel(63, 'a');
    validLabel += ".example.com";
    ServerList servers1 = {validLabel};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers1);
    config::Parser parser1((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers1, parser1.map.getValueStrings("Network", "NTP"));

    // Mixed case
    ServerList servers2 = {"NTP.Example.COM"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers2);
    config::Parser parser2((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers2, parser2.map.getValueStrings("Network", "NTP"));

    // Hyphen in middle
    ServerList servers3 = {"ntp-server.example.com"};
    EXPECT_CALL(manager.mockReload, schedule());
    interface.staticNTPServers(servers3);
    config::Parser parser3((confDir / "00-bmc-test0.network").native());
    EXPECT_EQ(servers3, parser3.map.getValueStrings("Network", "NTP"));
}

TEST_F(TestEthernetInterface, VLANCreationWithoutParentShouldThrow)
{
    // Test that creating a VLAN without a parent interface throws an exception
    AllIntfInfo info{InterfaceInfo{
        .type = ARPHRD_ETHER,
        .idx = 0,
        .flags = 0,
        .name = "test0.100",
        .parent_idx = std::nullopt, // Missing parent interface!
        .vlan_id = 100}};

    // Should throw std::runtime_error with message "Missing parent link"
    EXPECT_THROW(
        MockEthernetInterface(bus, manager, info, "/xyz/openbmc_test/network"s,
                              config::Parser()),
        std::runtime_error);
}

TEST_F(TestEthernetInterface, NicEnabledActivationPolicy)
{
    AllIntfInfo info1{InterfaceInfo{
        .type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "test1"}};

    // verify enabled by default, disable it and check written
    // config
    {
        MockEthernetInterface intf(
            bus, manager, info1,
            sdbusplus::object_path("/xyz/openbmc_test/network"),
            config::Parser());
        EXPECT_TRUE(intf.nicEnabled());

        EXPECT_CALL(manager.mockReload, schedule()).Times(1);
        EXPECT_FALSE(intf.nicEnabled(false));
        EXPECT_FALSE(intf.nicEnabled());
    }

    // Verify ActivationPolicy=down was written to configuration file
    config::Parser parser((confDir / "00-bmc-test1.network").native());
    auto actPolicy = parser.map.getLastValueString("Link", "ActivationPolicy");
    ASSERT_NE(actPolicy, nullptr);
    EXPECT_EQ(*actPolicy, "down");

    // Simulating daemon restart: reconstruct interface using the written config
    {
        MockEthernetInterface restartedIntf(
            bus, manager, info1,
            sdbusplus::object_path("/xyz/openbmc_test/network"), parser);
        // It should read ActivationPolicy=down and initialize nicEnabled as
        // false
        EXPECT_FALSE(restartedIntf.nicEnabled());

        // Re-enable the interface: should update file and emit reload schedule
        EXPECT_CALL(manager.mockReload, schedule()).Times(1);
        EXPECT_TRUE(restartedIntf.nicEnabled(true));
        EXPECT_TRUE(restartedIntf.nicEnabled());
    }

    // Verify ActivationPolicy was cleared from configuration file
    config::Parser updatedParser((confDir / "00-bmc-test1.network").native());
    EXPECT_EQ(updatedParser.map.getLastValueString("Link", "ActivationPolicy"),
              nullptr);

    // Test ActivationPolicy=up
    {
        std::filesystem::path confPath = confDir / "up.network";
        std::ofstream out(confPath);
        out << "[Link]\nActivationPolicy=up\n";
        out.close();

        config::Parser upParser(confPath.native());
        MockEthernetInterface upIntf(
            bus, manager, info1,
            sdbusplus::object_path("/xyz/openbmc_test/network"), upParser);
        EXPECT_TRUE(upIntf.nicEnabled());
    }

    // Test unmanaged link (enabled = false)
    {
        EthernetInterface unmanagedIntf(
            bus, manager, info1,
            sdbusplus::object_path("/xyz/openbmc_test/network"),
            config::Parser(), /*enabled=*/false);
        EXPECT_FALSE(unmanagedIntf.nicEnabled());
    }
}

TEST_F(TestEthernetInterface, RestoreStaticIPAndGatewayWhenNICDisabled)
{
    auto confPath = config::pathForIntfConf(confDir, "test1");
    {
        std::ofstream ofs(confPath);
        ofs << "[Match]\n"
            << "Name=test1\n"
            << "[Link]\n"
            << "ActivationPolicy=down\n"
            << "[Network]\n"
            << "DHCP=false\n"
            << "IPv6AcceptRA=false\n"
            << "Address=192.168.1.50/24\n"
            << "Address=2001:db8::50/64\n"
            << "[Route]\n"
            << "Gateway=192.168.1.1\n"
            << "GatewayOnLink=true\n"
            << "[Route]\n"
            << "Gateway=2001:db8::1\n"
            << "GatewayOnLink=true\n";
    }

    config::Parser parser(confPath);
    AllIntfInfo info{InterfaceInfo{
        .type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "test1"}};
    MockEthernetInterface intf(
        bus, manager, info, sdbusplus::object_path("/xyz/openbmc_test/network"),
        parser);

    EXPECT_FALSE(intf.nicEnabled());
    EXPECT_THAT(intf.addrs, UnorderedElementsAre(Key("192.168.1.50/24"_sub),
                                                 Key("2001:db8::50/64"_sub)));
    EXPECT_EQ(intf.addrs.at("192.168.1.50/24"_sub)->origin(),
              IP::AddressOrigin::Static);
    EXPECT_EQ(intf.addrs.at("2001:db8::50/64"_sub)->origin(),
              IP::AddressOrigin::Static);
    EXPECT_EQ(intf.defaultGateway(), "192.168.1.1");
    EXPECT_EQ(intf.defaultGateway6(), "2001:db8::1");
}

} // namespace network
} // namespace phosphor
