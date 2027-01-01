#pragma once
#define PROP_VALUE_MAX 92
#define PROP_NAME_MAX 32
inline int __system_property_get(const char*,char*v){v[0]=0;return 0;}
