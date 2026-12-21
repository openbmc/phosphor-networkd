#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct nl_msg;

namespace phosphor
{
namespace network
{
namespace ncsi
{

constexpr auto DEFAULT_VALUE = -1;
constexpr auto NONE = 0;
constexpr uint8_t CHANNEL_ID_NONE = 0x1f;

struct ChannelInfo
{
    uint32_t id;
    bool active;
    bool forced;
    uint32_t version_major, version_minor;
    std::string version;
    uint32_t link_state;
    std::vector<uint16_t> vlan_ids;
};

struct PackageInfo
{
    uint32_t id;
    bool forced;
    std::vector<ChannelInfo> channels;
};

struct InterfaceInfo
{
    std::vector<PackageInfo> packages;
};

using CallBack = int (*)(struct nl_msg* msg, void* arg);

namespace internal
{

struct infoCallBackContext
{
    InterfaceInfo* info;
};

extern CallBack infoCallBack;

} // namespace internal

struct NCSICommand
{
    /* constructs a message; the payload span is copied into the internal
     * command vector */
    NCSICommand(uint8_t opcode, uint8_t package, std::optional<uint8_t> channel,
                std::span<unsigned char> payload);

    uint8_t getChannel();

    uint8_t opcode;
    uint8_t package;
    std::optional<uint8_t> channel;
    std::vector<unsigned char> payload;
};

struct NCSIResponse
{
    uint8_t opcode;
    uint8_t response, reason;
    std::span<unsigned char> payload;
    std::vector<unsigned char> full_payload;

    // payload is a non-owning span into full_payload. Copying the object
    // would copy full_payload to a new buffer while leaving payload pointing
    // to the original buffer, resulting in an invalid span relationship.
    NCSIResponse() = default;
    NCSIResponse(const NCSIResponse&) = delete;
    NCSIResponse& operator=(const NCSIResponse&) = delete;

    // Moving transfers full_payload ownership while preserving payload as
    // a view into the same underlying buffer.
    NCSIResponse(NCSIResponse&&) = default;
    NCSIResponse& operator=(NCSIResponse&&) = default;

    /* Given an incoming response with full_payload set, check that we have
     * enough data for a correct response, and populate the rest of the struct
     * to suit
     */
    int parseFullPayload();
};

struct Interface
{
    /* @brief  This function will ask underlying NCSI driver
     *         to send an OEM command (command type 0x50) with
     *         the specified payload as the OEM data.
     *         This function talks with the NCSI driver over
     *         netlink messages.
     * @param[in] package - NCSI Package.
     * @param[in] channel - Channel number with in the package.
     * @param[in] opcode  - NCSI Send Command sub-operation
     * @param[in] payload - OEM data to send.
     * @returns the NCSI response message to this command, or no value on error.
     */
    virtual std::optional<NCSIResponse> sendCommand(NCSICommand& cmd) = 0;

    /**
     * @brief Create a string representation of this interface
     *
     * @returns a string containing an interface identifier, for logging
     */
    virtual std::string toString() = 0;

    /* virtual destructor for vtable */
    virtual ~Interface() {};
};

std::string to_string(Interface& interface);

struct NetlinkInterface : Interface
{
    /* implementations for Interface */
    std::optional<NCSIResponse> sendCommand(NCSICommand& cmd) override;
    std::string toString() override;

    /* @brief  This function will ask underlying NCSI driver
     *         to set a specific  package or package/channel
     *         combination as the preferred choice.
     *         This function talks with the NCSI driver over
     *         netlink messages.
     * @param[in] package - NCSI Package.
     * @param[in] channel - Channel number with in the package.
     * @returns 0 on success and negative value for failure.
     */
    int setChannel(int package, int channel);

    /* @brief  This function will ask underlying NCSI driver
     *         to clear any preferred setting from the interface.
     *         This function talks with the NCSI driver over
     *         netlink messages.
     * @returns 0 on success and negative value for failure.
     */
    int clearInterface();

    /* @brief  This function is used to dump all the info
     *         of the package and the channels underlying
     *         the package, or all packages if DEFAULT_VALUE
     *         is passed
     * @param[in] package - NCSI Package
     * @returns an InterfaceInfo with package data the specified package,
     *          or all packages if none is specified.
     */
    std::optional<InterfaceInfo> getInfo(int package);

    /* @brief  This function assigns a mask controlling responses to AEN from a
     * package.
     * @param[in] mask - A 32-bit mask integer
     * @returns 0 on success and negative value for failure.
     */
    int setPackageMask(unsigned int mask);

    /* @brief  This function sets the AEN mask for the channels inside the
     * selected package.
     * @param[in] package - NCSI Package.
     * @param[in] mask - A 32-bit mask integer
     * @returns 0 on success and negative value for failure.
     */
    int setChannelMask(int package, unsigned int mask);

    NetlinkInterface(int ifindex);

    int ifindex;
};

struct MCTPInterface : Interface
{
    std::optional<NCSIResponse> sendCommand(NCSICommand& cmd) override;
    std::string toString() override;

    MCTPInterface(int net, uint8_t eid);
    ~MCTPInterface();

  private:
    int sd;
    int net;
    uint8_t eid;

    std::optional<uint8_t> allocateIID();
};

} // namespace ncsi
} // namespace network
} // namespace phosphor
