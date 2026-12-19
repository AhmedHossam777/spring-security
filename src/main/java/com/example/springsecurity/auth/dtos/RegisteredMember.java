package com.example.springsecurity.auth.dtos;

import com.example.springsecurity.auth.Role;

public record RegisteredMember(String username, Role role) {}
