// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_UTIL_WINDOWS_KEYFILE_ACL_H
#define RCPU_UTIL_WINDOWS_KEYFILE_ACL_H

#ifdef _WIN32

#include <windows.h>
#include <aclapi.h>

#include <array>
#include <cstddef>
#include <string>
#include <vector>

namespace util {
namespace detail {

inline bool GetCurrentUserSid(std::vector<std::max_align_t>& token_user,
                              PSID& sid,
                              std::string& error)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        error = "cannot open process token";
        return false;
    }
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        error = "cannot query process token user";
        return false;
    }
    const size_t words =
        (static_cast<size_t>(needed) + sizeof(std::max_align_t) - 1) /
        sizeof(std::max_align_t);
    token_user.resize(words);
    const DWORD capacity = static_cast<DWORD>(token_user.size() * sizeof(std::max_align_t));
    if (!GetTokenInformation(token, TokenUser, token_user.data(), capacity, &needed)) {
        CloseHandle(token);
        error = "cannot query process token user";
        return false;
    }
    CloseHandle(token);
    sid = reinterpret_cast<TOKEN_USER*>(token_user.data())->User.Sid;
    return sid != nullptr;
}

inline PSID MakeWellKnownSid(WELL_KNOWN_SID_TYPE type,
                             std::array<unsigned char, SECURITY_MAX_SID_SIZE>& buffer)
{
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!CreateWellKnownSid(type, nullptr, buffer.data(), &size)) {
        return nullptr;
    }
    return reinterpret_cast<PSID>(buffer.data());
}

inline bool IsOneOf(PSID sid, PSID a, PSID b, PSID c, PSID d)
{
    return sid != nullptr &&
           ((a != nullptr && EqualSid(sid, a)) ||
            (b != nullptr && EqualSid(sid, b)) ||
            (c != nullptr && EqualSid(sid, c)) ||
            (d != nullptr && EqualSid(sid, d)));
}

} // namespace detail

/**
 * Restrict a file to the current user, SYSTEM and Administrators. The DACL is
 * protected so broad inherited ACEs from a shared parent directory do not
 * remain on the key file.
 */
inline bool SetWindowsPrivateAcl(const std::string& path, std::string& error)
{
    std::vector<std::max_align_t> token_user;
    PSID user_sid = nullptr;
    if (!detail::GetCurrentUserSid(token_user, user_sid, error)) {
        return false;
    }
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> system_buffer{};
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> admins_buffer{};
    PSID system_sid = detail::MakeWellKnownSid(WinLocalSystemSid, system_buffer);
    PSID admins_sid = detail::MakeWellKnownSid(WinBuiltinAdministratorsSid, admins_buffer);
    if (system_sid == nullptr || admins_sid == nullptr) {
        error = "cannot create well-known key-file SIDs";
        return false;
    }

    EXPLICIT_ACCESS_A entries[3]{};
    PSID sids[3] = {user_sid, system_sid, admins_sid};
    for (size_t i = 0; i < 3; ++i) {
        entries[i].grfAccessPermissions = FILE_ALL_ACCESS;
        entries[i].grfAccessMode = GRANT_ACCESS;
        entries[i].grfInheritance = NO_INHERITANCE;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.TrusteeType = (i == 0) ? TRUSTEE_IS_USER
                                                   : TRUSTEE_IS_WELL_KNOWN_GROUP;
        entries[i].Trustee.ptstrName = reinterpret_cast<LPSTR>(sids[i]);
    }
    PACL dacl = nullptr;
    if (SetEntriesInAclA(3, entries, nullptr, &dacl) != ERROR_SUCCESS) {
        error = "cannot build PQ key-file DACL";
        return false;
    }
    const DWORD status = SetNamedSecurityInfoA(
        const_cast<LPSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(dacl);
    if (status != ERROR_SUCCESS) {
        error = "cannot set PQ key-file DACL";
        return false;
    }
    return true;
}

/**
 * Check that a key file DACL grants access only to its owner, the current
 * process user, SYSTEM and Administrators. Object/callback allow ACEs are
 * rejected rather than parsed with a potentially ambiguous SID offset.
 */
inline bool CheckWindowsPrivateAcl(const std::string& path, std::string& error)
{
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD status = GetNamedSecurityInfoA(
        path.c_str(), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    if (status != ERROR_SUCCESS || owner == nullptr || dacl == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        error = "cannot read PQ key-file ACL";
        return false;
    }

    std::vector<std::max_align_t> token_user;
    PSID user_sid = nullptr;
    bool private_ok = true;
    if (!detail::GetCurrentUserSid(token_user, user_sid, error)) {
        private_ok = false;
    }
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> system_buffer{};
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> admins_buffer{};
    PSID system_sid = detail::MakeWellKnownSid(WinLocalSystemSid, system_buffer);
    PSID admins_sid = detail::MakeWellKnownSid(WinBuiltinAdministratorsSid, admins_buffer);
    if (private_ok && (system_sid == nullptr || admins_sid == nullptr)) {
        error = "cannot create well-known key-file SIDs";
        private_ok = false;
    }

    if (private_ok) {
        ACL_SIZE_INFORMATION acl_info{};
        if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
            private_ok = false;
        } else {
            for (DWORD i = 0; i < acl_info.AceCount && private_ok; ++i) {
                void* raw_ace = nullptr;
                if (!GetAce(dacl, i, &raw_ace)) {
                    private_ok = false;
                    break;
                }
                const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
                switch (header->AceType) {
                case ACCESS_ALLOWED_ACE_TYPE: {
                    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
                    PSID sid = reinterpret_cast<PSID>(
                        const_cast<DWORD*>(&ace->SidStart));
                    if (!detail::IsOneOf(sid, owner, user_sid, system_sid, admins_sid)) {
                        private_ok = false;
                    }
                    break;
                }
                case ACCESS_DENIED_ACE_TYPE:
                case SYSTEM_AUDIT_ACE_TYPE:
                case SYSTEM_ALARM_ACE_TYPE:
                case ACCESS_DENIED_OBJECT_ACE_TYPE:
                case SYSTEM_AUDIT_OBJECT_ACE_TYPE:
                case SYSTEM_ALARM_OBJECT_ACE_TYPE:
                case SYSTEM_AUDIT_CALLBACK_ACE_TYPE:
                case SYSTEM_ALARM_CALLBACK_ACE_TYPE:
                case SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE:
                case SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE:
                case SYSTEM_MANDATORY_LABEL_ACE_TYPE:
                case SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE:
                case SYSTEM_SCOPED_POLICY_ID_ACE_TYPE:
                    break;
                default:
                    // ACCESS_ALLOWED_OBJECT_ACE / callback allow ACEs are
                    // intentionally rejected: their SID offset depends on the
                    // ACE flags, and they are not needed for private key files.
                    private_ok = false;
                    break;
                }
            }
        }
    }

    if (descriptor != nullptr) LocalFree(descriptor);
    if (!private_ok) {
        if (error.empty()) {
            error = "PQ key-file ACL is too open; restrict it to the owning user";
        }
        return false;
    }
    return true;
}

} // namespace util

#endif // _WIN32

#endif // RCPU_UTIL_WINDOWS_KEYFILE_ACL_H
