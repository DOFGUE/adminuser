package co.edu.usco.springBoot_securityMemory.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.security.Principal;

@Controller
public class ViewController {

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/")
    public String root(Principal principal) {
        // simple redirect based on role is handled by success handler; fallback
        return principal == null ? "login" : "redirect:/user/home";
    }
}
