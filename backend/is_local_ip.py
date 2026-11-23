def is_local(ip):
    print(ip.split('.'))
    # Need to identify reserved portion based on subnet mask
    #1. Take the subnet mask, and identify the reserved portion.
    #2 For the octets containing 255, is fully reserved, so we can just take from the host ip/ gateway ip.
    # octets with 0 are completely free, but values of 1-254 are partially reserved. 
    # 3. To find the partial reserved address, take the binary amount of the octet, and do 256 - binary amount. i.e 256 - 192 for 255.255.192.0
    # which is 64, so you count from the last octet up to the fully reserved portion in multiples of 64.  So in this example the private network
    #  network block ranges from 192.168.64.0 up to 192.168.127.255 