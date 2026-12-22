package com.homeofcode.wgkeyman;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class RootController {

    @GetMapping("/")
    public String index() {
        return "redirect:/wg/";
    }

    /** Where POST /logout lands. Public: by now there is no session to check. */
    @GetMapping("/signed-out")
    public String signedOut() {
        return "wg-signed-out";
    }
}
