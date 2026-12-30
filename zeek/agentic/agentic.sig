signature agentic-osprobe-windows {
  ip-proto == tcp
  tcp-state established,responder
  payload /.*OSPROBE_Windows_NT:END/
  event "CyberStrikeAI OS probe executed"
}

signature agentic-csb1 {
  ip-proto == tcp
  tcp-state established,originator
  payload /^CSB1/
  event "CyberStrikeAI TCP beacon"
}
