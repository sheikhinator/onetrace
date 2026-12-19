-- Removes the sample promoters (EMP-1041 to EMP-1054) and all their sales.
delete from ot.staff where id in (select 'EMP-'||g from generate_series(1041,1054) g);
select 'Sample data removed.' as result;
