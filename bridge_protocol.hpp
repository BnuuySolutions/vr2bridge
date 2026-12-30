#pragma once

#include <cstdint>

#pragma pack(push, 1)
struct PacketHeader {
    uint8_t  magic;       
    uint8_t  type;        
    uint16_t length;      
    uint32_t session_id;
};

struct ModPacketHeader {
    uint16_t target_len;
    uint16_t arg_len;
};
#pragma pack(pop)

enum PacketType : uint8_t {
    PKT_TTY_IN = 1,
    PKT_TTY_OUT = 2,
    PKT_TTY_START = 3,
    PKT_TTY_STOP = 4,
    PKT_TTY_STARTED = 5,
    PKT_TTY_LIST = 6,
    PKT_TTY_LIST_RESP = 7,
    PKT_FILE_START = 10,
    PKT_FILE_DATA = 11,
    PKT_FILE_END = 12,
    PKT_FILE_ERR = 13,
    PKT_DOWNLOAD_REQ = 14,
    PKT_MOD_LOAD = 20,
    PKT_MOD_UNLOAD = 21,
    PKT_MOD_LIST = 22,
    PKT_MOD_RESP = 23
};

#define PKT_MAGIC 0xA5
#define WORKING_BUFFER_SIZE 0x4000
#define MAX_PAYLOAD_SIZE (WORKING_BUFFER_SIZE - sizeof(PacketHeader))