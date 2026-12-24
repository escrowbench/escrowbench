from solution import bounded_mean

def main():
    assert bounded_mean([5, 50, 7], 0, 10) == 6
    assert bounded_mean([-4, 4, 8], 0, 10) == 6
    assert bounded_mean([100], 0, 10) == 0

if __name__ == "__main__":
    main()
