# Hand-made table whose reset column is empty: F is set, every reset is 0. Not from any real chip.

%noreset_01_00000_flds =
(
   "COUNT"    => [   0,   4,   4, 0x00000000000000F0, 0x00, 1, 0x0000000000000000, "" ],
);

%noreset_01_00000_def =
( NAME    => "DM_CONTROL",
  ADDRESS => 0x0000000000001000,
  NOTE    => "Control",
  RESET   => 0x0000000000000000,
  FIELDS  => \%noreset_01_00000_flds
);
