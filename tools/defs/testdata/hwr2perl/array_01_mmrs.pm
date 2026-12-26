# Hand-made table of a repeated register numbered from 1. Not from any real chip.

%array_01_00000_flds =
(
   "VALUE"    => [   0,   0,  16, 0x000000000000FFFF, 0x00, 0, 0x0000000000000000, "" ],
);

%array_01_00000_def =
( NAME    => "DM_DETAIL_1",
  ADDRESS => 0x0000000000001000,
  NOTE    => "",
  RESET   => 0x0000000000000000,
  FIELDS  => \%array_01_00000_flds
);

%array_01_00001_def =
( NAME    => "DM_DETAIL_2",
  ADDRESS => 0x0000000000001080,
  NOTE    => "",
  RESET   => 0x0000000000000000,
  FIELDS  => \%array_01_00000_flds
);

# One past the end of the repo's array.
%array_01_00002_def =
( NAME    => "DM_DETAIL_3",
  ADDRESS => 0x0000000000001100,
  NOTE    => "",
  RESET   => 0x0000000000000000,
  FIELDS  => \%array_01_00000_flds
);
