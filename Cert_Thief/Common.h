#pragma once

#include <windows.h>
#include <vector>
#include <cstdio>

#define DBG_DEBUG(fmt, ...) printf("" fmt "\n", ##__VA_ARGS__)
#define DBG_ERROR(fmt, ...) printf("" fmt "\n", ##__VA_ARGS__)
