package com.example.springsecurity.auth.registration;

import com.example.springsecurity.accounts.Role;

public record RegisteredMember(String username, Role role) {}
