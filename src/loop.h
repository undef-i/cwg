#pragma once

#include "device.h"

int loop_run (Dev *d, int ctl);
void loop_stop (void);
bool io_mode (void);
void io_notify (void);
void io_list_lock (void);
void io_list_unlock (void);
