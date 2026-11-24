#pragma once

#include <jni.h>

#include <string>

namespace noc::detail {

bool in_rewrite_scope(const char* name);
bool is_transform_target(const char* name);
bool should_skip_class(const char* name);
std::string extract_internal_class_name(jint length, const unsigned char* data);
bool inspect_entity_subclass(const char* name, jint length, const unsigned char* data);
bool is_guarded_entity_class(const char* name);
bool is_guarded_screen_class(const char* name);

}  // namespace noc::detail
